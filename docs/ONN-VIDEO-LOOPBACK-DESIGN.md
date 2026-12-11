# Onn TV box: seeing video (design for approval, nothing built)

## Dad: the short version
- **Today EyeGuard cannot see video on the TV box.** Jellyfin, SmartTube and YouTube TV come out black, so it cannot detect nudity in them.
- **We found a way that worked in a test on 2026-12-10:** the box's video chip can hand over a small copy of what is on the TV.
- **The cost:** a second small program runs on the box with full control of it ("root"), and that program can see the screen.
- **Nothing you get today is removed.** This adds a second way of looking, with its own alerts.

**Two questions. Please answer each in a comment on this pull request, from your own account. Merging alone is not an answer.**
1. The box was rooted on 2026-12-05 and your written approval is not on record. **Do you approve the box staying rooted? (yes / no)**
2. **Do you approve building the video helper described below? (yes / no)**

## What was tested (2026-12-10, test program only, `sauron/onn-vdin-probe` at fd5c755)
Run by Agent IT over ADB with Jonah at the TV. The program prints numbers only and saves no picture.

| Scene | Screenshot (what EyeGuard uses today) | Video chip copy |
|---|---|---|
| Jellyfin 1080p | black | lit and changing, 6 of 6 |
| Jellyfin 4K Dolby Vision | mostly black | lit and changing |
| SmartTube | black | 6 of 6 changing; first two nearly black, then lit |
| YouTube TV | black | not tried (copy-protected) |

- Each copy took about 0.5 to 0.65 s, including starting and stopping the capture. The video format and quality settings were not touched.
- Stutter: Jonah saw none. The system's missed-frame count rose by 14 in 3 quiet minutes and by 10 in 3 minutes with 12 captures. That counter is
  for screen composition; **no counter for dropped video frames was found**.
- **Not shown:** that the copied picture is correct (colour order, orientation), behaviour over days, or the extra load of running the detector on it.

## How it would work
**1. A helper, in a new Magisk module `onn_frames` (new root code).** A small native program built from the tested capture code. It
- takes one 320x180 copy only when the monitor asks, at most one every 10 s, and keeps nothing;
- has no network code and writes no file;
- sends the copy to the monitor through an in-memory local socket. **Each end checks who is on the other end:** the helper sends only to the
  EyeGuard app's user id, and the app accepts only from root. Another app can neither receive the screen nor feed fake pictures this way.

**2. The monitor (new build).** Every 15 s while the TV is on it takes today's screenshot, unchanged, **and** asks for the video copy. Both go
through the same on-box detector (it shrinks every picture to 320 wide anyway, so the copy loses no detail). A hit is blurred and encrypted
exactly as today. The monitor itself gets no root.
While YouTube TV is on screen the helper is not asked, and today's title records continue.

**3. The server (SQL you would run).** New counts per report, kept apart from today's: copies asked, received, black, distinct, skipped for
YouTube TV. A skip is honoured only with a title record, as the black-frame exemption is today. New alerts, only once you mark the approved
build as needing video:
- **"Video capture stopped"**: TV on and most requested copies missing for 15 minutes. A build or box that stops sending these counts also alerts.
- **"Video capture only sees black"**: TV on and almost all copies black for 30 minutes.

The server also checks that copies asked plus copies skipped keeps up with the screenshots taken. **A monitor that simply stops asking
therefore counts as "capture stopped"**, not as nothing to report.

## What does not change
All current alerts, including "only seeing black", keep working on screenshots exactly as now. So **that email will still arrive during SmartTube
and Jellyfin even though the video copy is watching.** Quietening it later would reduce an alert: a separate pull request marked
"⚠️ REDUCES COVERAGE", and only after the video copy has run reliably.

## Risks and limits
- **More root code that can see the screen.** A fault or tampering there could expose it. It is reviewed in a pull request, and the root report
  (`docs/ONN-PHASE-C-ROOT-FACTS.md`) lists every module with a fingerprint, so adding or editing the helper alerts you. You would record a new baseline.
- **Who the helper trusts.** It identifies the monitor by its app user id. Someone who removes the monitor and installs another app under the
  same name could receive copies; removing the monitor raises today's alerts.
- **The capture device is open to every user on the box by file permission** (`/dev/video12`, as shipped). Android's security policy should stop
  ordinary apps; that has not been tested and is one of the checks below.
- **A flagged picture from the video copy is smaller** (320x180) than a screenshot. It is blurred either way.
- **A rooted box can still lie.** Someone with root can feed the monitor a harmless picture. This is detection, not proof.
- **A system update could break it.** You would get "Video capture stopped".
- **A bad module can stop the box from starting.** How to remove it in that case must be written down and tried before install.
- **Whether Magisk starts these modules after a restart has never been seen.** It needs one restart test, with Jonah's OK.
- Copy-protected video is expected to stay unseen.

## Build order, with stop points
1. Dad answers both questions.
2. Checks at the TV, before any real code:
   - **Picture correct:** play a test card with known coloured corners; the helper reports each corner's average colour (numbers only).
   - **No other app can open the capture device:** an ordinary test app must be refused.
   - **No stutter with the detector running:** 30 minutes of 4K with capture and detection every 15 s. Any visible glitch, any change in picture
     quality, or clearly more missed frames than a quiet run means **stop** (Jonah's rule).
3. Pull request with the helper, app and SQL, with tests, including that each new alert fires and a normal day stays silent.
4. Dad merges and runs the SQL. IT builds (two identical builds), Jonah signs, Dad approves the build.
5. Install at the TV, restart test, a week of watching, then Dad records the new baseline and switches "needs video" on.

## Undoing it
Remove the module and install the previous build. Switching "needs video" off again, and dropping the two new alerts, reduces what you get,
so it needs Jonah's and your written approval.

## If the answer is no
Video on the box stays unseen. The choices are to accept that, or to limit or remove video apps there.
