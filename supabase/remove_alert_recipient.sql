-- EyeGuard (2026-12-03): remove ONE address from the central alert recipient list. Run by Dad.
--
-- REDUCES COVERAGE (fewer addresses receive alerts): approved by Jonah in chat 2026-12-02; Dad's GitHub review is the second approval.
-- WHY: alerts go to Dad, one Gmail address and one Proton address. Jada's Gmail forwards to the Proton address, so the Proton inbox
-- gets every alert twice (two copies identical to the microsecond, 2026-12-02 21:15). Jonah chose to drop the Gmail address.
-- WHAT THIS CHANGES: removes the one address typed below from public.eg_mail_config.recipients (the list every sender uses through
-- eg_mail_to()). Nothing else. It refuses to run if the address is still the placeholder, and refuses if fewer than 2 recipients would remain.
-- BEFORE YOU RUN: on the drop_addr line below (one place), replace the placeholder with the exact address to drop. The address is
-- deliberately NOT in the repo.
-- ROLLBACK: update public.eg_mail_config set recipients = recipients || jsonb_build_array('<address>'), changed_at = now() where id = 1;

do $do$
declare
  drop_addr text := 'REPLACE-WITH-ADDRESS@example.invalid';
  cur jsonb; keep jsonb;
begin
  if drop_addr like 'REPLACE-WITH-%' then
    raise exception 'remove_alert_recipient: type the address to remove on the drop_addr line first. Nothing changed.';
  end if;
  select recipients into cur from public.eg_mail_config where id = 1;
  if cur is null then
    raise exception 'remove_alert_recipient: eg_mail_config has no recipient list. Nothing changed.';
  end if;
  if not exists (select 1 from jsonb_array_elements_text(cur) e where lower(e) = lower(drop_addr)) then
    raise notice 'remove_alert_recipient: that address is not on the list (already removed?). Nothing changed.';
    return;
  end if;
  select coalesce(jsonb_agg(e order by ord), '[]'::jsonb) into keep
    from jsonb_array_elements_text(cur) with ordinality as t(e, ord) where lower(e) <> lower(drop_addr);
  if jsonb_array_length(keep) < 2 then
    raise exception 'remove_alert_recipient: this would leave fewer than 2 recipients. Nothing changed.';
  end if;
  update public.eg_mail_config set recipients = keep, changed_at = now() where id = 1;
  raise notice 'remove_alert_recipient: removed; % recipients remain', jsonb_array_length(keep);
end $do$;

-- VERIFY: the list the senders now use (check by eye: Dad's address and the Proton address are still there)
select public.eg_mail_to() as recipients, jsonb_array_length(public.eg_mail_to()) as how_many;
