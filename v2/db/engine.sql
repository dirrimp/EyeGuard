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

create or replace function eg2.tick() returns void
language plpgsql security definer set search_path = eg2, public as $$
declare r record;
begin
  perform pg_advisory_xact_lock(hashtext('eg2.tick'));
  for r in select * from eg2.state where firing is not null loop
    if r.firing then
      insert into eg2.incident (rule, detail) values (r.rule, r.detail)
        on conflict (rule) where closed_at is null do nothing;
      if found then
        perform eg2.queue(r.rule, r.detail);
      else
        update eg2.incident i set notified_at = now()
          from eg2.rule x
         where i.rule = r.rule and i.closed_at is null and x.id = i.rule
           and now() - i.notified_at >= x.repeat_every;       -- null repeat_every never matches
        if found then perform eg2.queue(r.rule, r.detail); end if;
      end if;
    else
      update eg2.incident set closed_at = now() where rule = r.rule and closed_at is null;
      if found then perform eg2.queue(r.rule, r.detail, true); end if;
    end if;
  end loop;
  perform eg2.deliver();
  delete from eg2.outbox   where queued_at < now() - interval '30 days' and (sent_at is not null or shadowed);
  delete from eg2.incident where closed_at < now() - interval '90 days';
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
