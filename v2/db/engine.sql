-- EyeGuard v2 alert engine. The whole mechanism: rules (rows), a view that says which are true right now,
-- one incident per rule while it lasts, and an outbox. Installs beside v1 and changes nothing in it.
-- eg2.state (alerts.sql) returns (rule, firing, detail):
--   true  = bad now: open an incident and email once (again every rule.repeat_every, if set)
--   false = healthy: close the incident (and send the all-clear, if the rule has one)
--   null  = cannot tell (asleep, monitor stale, not held long enough): leave the incident exactly as it is
-- SHADOW by default: emails are only recorded in eg2.outbox. A rule sends nothing until eg2.go_live(rule).
-- ROLLBACK: select cron.unschedule('eyeguard-v2-tick'); drop schema eg2 cascade;

create schema if not exists eg2;
revoke all on schema eg2 from public, anon, authenticated, service_role;

create table if not exists eg2.rule (
  id              text primary key,
  via             text not null default 'main' check (via in ('main', 'jada', 'mdm')),  -- which v1 sender
  subject         text not null,
  body            text not null,                                                      -- {detail} is filled in
  repeat_every    interval check (repeat_every >= interval '1 hour'),
  recover_subject text,
  recover_body    text,
  live            boolean not null default false,
  check ((recover_subject is null) = (recover_body is null))
);

create table if not exists eg2.incident (
  id          bigint generated always as identity primary key,
  rule        text not null references eg2.rule,
  opened_at   timestamptz not null default now(),
  notified_at timestamptz not null default now(),
  closed_at   timestamptz,
  detail      text
);
-- The one guarantee that replaces every v1 *_alerted flag: a rule cannot be open twice.
create unique index if not exists incident_one_open on eg2.incident (rule) where closed_at is null;

create table if not exists eg2.outbox (
  id        bigint generated always as identity primary key,
  rule      text not null references eg2.rule,
  subject   text not null,
  html      text not null,
  queued_at timestamptz not null default now(),
  sent_at   timestamptz,          -- live: handed to the sender
  shadowed  boolean not null default false
);

insert into eg2.rule (id, subject, body, repeat_every) values
 ('engine.broken', '🚨 EyeGuard — the alert engine has an error',
  '<p><b>Part of the v2 alert engine failed, so an alert may be missing.</b></p><p>{detail}</p><p>Check the dashboard.</p>',
  interval '3 hours')
on conflict (id) do update set subject = excluded.subject, body = excluded.body, repeat_every = excluded.repeat_every;

create or replace function eg2.queue(p_rule text, p_detail text, p_recovery boolean default false)
returns void language sql security definer set search_path = eg2, public as $$
  insert into eg2.outbox (rule, subject, html)
  select r.id,
         case when p_recovery then r.recover_subject else r.subject end,
         replace(case when p_recovery then r.recover_body else r.body end, '{detail}', coalesce(p_detail, ''))
    from eg2.rule r
   where r.id = p_rule and (not p_recovery or r.recover_subject is not null);
$$;

-- One failed email stays queued and is retried next tick; it never blocks the others. Rows are locked, so the
-- tick and an event trigger running at once cannot send the same email twice.
create or replace function eg2.deliver() returns void
language plpgsql security definer set search_path = eg2, public as $$
declare m record;
begin
  for m in select o.id, o.subject, o.html, r.via, r.live from eg2.outbox o join eg2.rule r on r.id = o.rule
            where o.sent_at is null and not o.shadowed order by o.id for update of o skip locked loop
    if not m.live then
      update eg2.outbox set shadowed = true where id = m.id;
      continue;
    end if;
    begin
      if m.via = 'jada'   then perform public.eg_send_email_jada(m.subject, m.html);
      elsif m.via = 'mdm' then perform public.eg_send_email_mdm(m.subject, m.html);
      else                     perform public.eg_send_email(m.subject, m.html);
      end if;
      update eg2.outbox set sent_at = now() where id = m.id;
    exception when others then
      raise warning 'eg2.deliver: outbox % not sent (%), will retry', m.id, sqlerrm;
    end;
  end loop;
end $$;

-- What one answer from eg2.state does to the incident and the outbox.
create or replace function eg2.apply(p_rule text, p_firing boolean, p_detail text) returns void
language plpgsql security definer set search_path = eg2, public as $$
begin
  if p_firing then
    insert into eg2.incident (rule, detail) values (p_rule, p_detail) on conflict (rule) where closed_at is null do nothing;
    if found then
      perform eg2.queue(p_rule, p_detail);
    else
      update eg2.incident i set notified_at = now()
        from eg2.rule x
       where i.rule = p_rule and i.closed_at is null and x.id = i.rule
         and now() - i.notified_at >= x.repeat_every;       -- null repeat_every never matches
      if found then perform eg2.queue(p_rule, p_detail); end if;
    end if;
  else
    update eg2.incident set closed_at = now() where rule = p_rule and closed_at is null;
    if found then perform eg2.queue(p_rule, p_detail, true); end if;
  end if;
end $$;

-- Each rule is read and applied on its own, so one broken query cannot silence the others; it is reported instead.
create or replace function eg2.tick() returns void
language plpgsql security definer set search_path = eg2, public as $$
declare r record; s record; bad text := '';
begin
  perform pg_advisory_xact_lock(hashtext('eg2.tick'));
  for r in select id from eg2.rule order by id loop
    begin
      for s in select firing, detail from eg2.state where rule = r.id and firing is not null loop
        perform eg2.apply(r.id, s.firing, s.detail);
      end loop;
    exception when others then
      bad := bad || r.id || ' (' || replace(sqlerrm, '<', '&lt;') || ') ';
    end;
  end loop;
  perform eg2.apply('engine.broken', bad <> '', bad);
  perform eg2.deliver();
  delete from eg2.outbox   where queued_at < now() - interval '30 days' and (sent_at is not null or shadowed);
  delete from eg2.incident where closed_at < now() - interval '90 days';
end $$;

-- An event alert that could not be built: say so (at most once an hour) instead of losing it quietly.
create or replace function eg2.broken(p_what text) returns void
language plpgsql security definer set search_path = eg2, public as $$
begin
  if not exists (select 1 from eg2.outbox where rule = 'engine.broken' and queued_at > now() - interval '1 hour') then
    perform eg2.queue('engine.broken', replace(p_what, '<', '&lt;'));
    perform eg2.deliver();
  end if;
exception when others then
  raise warning 'eg2.broken: %', sqlerrm;
end $$;

-- Cut one rule over to real email. Its open incident is closed first, so a problem that is already happening
-- is emailed on the next tick instead of counting as "already told" from a shadow record.
create or replace function eg2.go_live(p_rule text) returns void
language plpgsql security definer set search_path = eg2, public as $$
begin
  perform 1 from eg2.rule where id = p_rule;
  if not found then raise exception 'no such rule: %', p_rule; end if;
  -- close while still shadow, so this bookkeeping close never touches the dashboard's incident log
  update eg2.incident set closed_at = now() where rule = p_rule and closed_at is null;
  update eg2.rule set live = true where id = p_rule;
end $$;

revoke all on all tables in schema eg2 from public, anon, authenticated, service_role;
revoke execute on all functions in schema eg2 from public, anon, authenticated, service_role;
