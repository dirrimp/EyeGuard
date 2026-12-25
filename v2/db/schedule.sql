-- Run after engine.sql and alerts.sql. Shadow mode: records, sends nothing.
select cron.unschedule('eyeguard-v2-tick') where exists (select 1 from cron.job where jobname = 'eyeguard-v2-tick');
select cron.schedule('eyeguard-v2-tick', '* * * * *', $$ select eg2.tick(); $$);
-- VERIFY a few minutes later (expect live_rules = 0, one active job, and no rows with a sent_at):
select (select count(*) from eg2.rule where live) as live_rules,
       (select active from cron.job where jobname = 'eyeguard-v2-tick') as scheduled,
       (select count(*) from eg2.outbox where sent_at is not null) as emails_sent;
-- COMPARE with the emails v1 really sent:
-- select queued_at, rule, subject from eg2.outbox order by id desc limit 50;
