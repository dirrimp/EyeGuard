# Yattee request log: spec, rollout order and approvals

**Status: PROPOSAL, nothing installed. ⚠️ REDUCES COVERAGE until the log is live and proven.** Once a phone watches YouTube through Yattee, the router sees only the home server, not what is watched. This design replaces that lost view with a request-level log. The reduction is only closed when the proof steps below pass. Needs Dad's merge and Jonah's decisions (marked **DECISION**).

Design rule (Jonah, 2026-12-21): **Jada is monitored, not restricted. Jonah is monitored AND restricted.** This document adds monitoring for both; the restrictions for Jonah are in a separate PR (Safari deny list).

## Decisions made (per Agent 01 relaying Jonah, 2026-12-21)
- Retention: **30 days** (logrotate, `g11/yattee/logrotate-yattee`).
- Yattee downloads: **ON**. Because offline viewing cannot be seen, **every download request is logged and counted**; each person's downloads show as a yellow dashboard row (not an email). A download is the only trace of offline viewing.
- Both phones (Jada's and Jonah's) use Yattee. Jonah's own YouTube block is a later, separate PR and only after this is proven.
- Written agreements: see the end of this file.

## Pieces
| Piece | File | Who |
|---|---|---|
| nginx vhost + request log (LAN/WG only) | `g11/yattee/nginx-yattee.conf` | IT installs |
| log rotation, 30 days | `g11/yattee/logrotate-yattee` | IT installs |
| analyzer (cron, every minute) + config | `g11/yattee/yattee_log.py`, `yattee-log.json.example` | IT installs, Sauron maintains |
| heartbeat + silence + canary alerts | `supabase/yattee_log.sql` | **Dad runs it himself** |
| Yattee Server container | not in this PR | IT, after the proof steps |

## What is logged, and what is not
One tab-separated line per request: time, client address, method, **path without query string**, status, bytes, and only four arguments: `q` (search text), `url` (extract link), `proxy_mode`, `eg_canary`. **Never logged:** the stream `token`, the Authorization header, cookies, response bodies. The file is mode 640, owned by a service user (`yattee-log`), in `/var/log/yattee/`. **No agent reads it** (same rule as the router logs): the analyzer reads it locally and only sends flags and counts.

What leaves the G11: (1) a flag row only when a search or link matches the router's `explicit_terms` (reason names the matched term and the person, **not** the query); (2) one yellow row when downloads happen (a count, no ids); (3) a yellow row when Yattee is used from an address not on the monitored list; (4) a heartbeat with counts only.

## What it sees and misses (honest limits)
- Sees: searches, channel and video requests (by id), extract links, downloads, who (by address).
- **Misses: video titles** (only ids are logged; a title look-up is a later option), what is **watched offline** after a download, any YouTube path that does not use Yattee (Safari, the YouTube app, a public Invidious instance or another app: the router still sees those domains), and the person when two people share an address.
- Whoever holds the phone can point the app at another server. Detection, not prevention: the router's DNS monitor still sees that domain, and YouTube is blocked on Jonah's phone only after this is proven.
- Client identity is the **source address** (WireGuard peers are fixed: 10.1.0.5 Jada's iPhone, 10.1.0.3 Jonah's). A phone on home Wi-Fi needs a DHCP reservation, which is IT's lane.

## Alerts (server-verified; the analyzer is not trusted to report its own death)
`supabase/yattee_log.sql`, modelled on the MDM heartbeat: no heartbeat for >5 min → email once, all-clear when back; heartbeats arrive but the **canary** is missing from the log for >10 min → email once. The canary is a request the analyzer sends through nginx each run with a random nonce, then looks for it in the log on the next run. A log that silently stops looks like "nobody watched anything", and this is what catches it. The check only arms after the first heartbeat, so running the SQL early cannot cause false alarms; once armed, silence cannot switch it off. Recipients: same as the app-install emails.

## Rollout order (nothing is skipped; each step is a gate)
1. Dad reviews and merges this PR and runs `supabase/yattee_log.sql` (IT first tests it on a scratch database; the author had none).
2. IT: service user `yattee-log`, `/var/log/yattee` (750, owner `yattee-log`), install nginx vhost, logrotate, config (mode 600) and cron: `* * * * * /usr/bin/python3 /opt/kev/yattee/yattee_log.py`.
3. IT: start the Yattee Server container bound to **127.0.0.1:8085 only**, with the admin created **before** the vhost is exposed (`/api/setup/*` is public until the first admin exists), downloads allowed.
4. **Spike / proof, with Jonah's own test phone or a laptop, NOT either family phone:**
   a. search for a harmless word: the line appears, the `token` argument is absent, the word is NOT in any outgoing flag;
   b. search a term from `explicit_terms` (use the test term list, not a real one): one flagged row arrives and an email goes out;
   c. start a download: the yellow download row shows the count;
   d. stop nginx logging (or the analyzer): the silence and canary emails arrive, and the all-clear when restored;
   e. rotate the log (`logrotate -f`): lines before and after rotation are all read;
   f. confirm `access.log` is unreadable to the agents' accounts.
5. Only then does Jada's or Jonah's phone point at Yattee. Not before.
6. Only after step 5 on Jonah's phone: the YouTube block PR (Safari deny list entry `youtube` + the app-deny flow).

## Costs
About 200 bytes a line: a busy day (2,000 requests) is ~0.4 MB, 30 days ~12 MB. Analyzer: one short Python run a minute. Yattee Server memory is not documented (Python, yt-dlp, deno, ffmpeg): measure it in the spike. The download cache is bounded by Yattee's `proxy_download_max_age` (default 24 h).

## Open items
- **DECISION (Jonah, Dad):** is the log's own privacy acceptable? It holds Jada's and Jonah's search text for 30 days on the G11, readable only by `yattee-log` and root.
- Title look-up for watched ids (would need a G11-side yt-dlp metadata call): not built.
- Whether a download is fetched through `/proxy/fast/` or the `proxy_mode=download` argument depends on the Yattee client; the analyzer counts both. The spike confirms which one the real app uses.

## Written agreements (to be signed in the PR by each person, from their own GitHub or by their own reply to Dad)
- Jada: "I agree EyeGuard records which Yattee searches, links and downloads I make from my phone, keeps the log for 30 days, and tells my accountability partners when a search matches the explicit-term list. I am monitored, not restricted." — Jada: ________  Date: ______
- Jonah: "I agree the same applies to my phone, in addition to the restrictions I have chosen." — Jonah: ________  Date: ______
