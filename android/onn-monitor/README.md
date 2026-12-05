# EyeGuard Onn monitor (version 0.3.0: health + on-box exposure detection + YouTube TV black-frame exemption)

Design and conditions: `docs/ONN-SCREEN-MONITOR-REVIEW.md` (#162), `docs/ONN-PHASE3-DETECTION-DESIGN.md` (#166). Database side:
`supabase/onn_monitor_phase1.sql` and `onn_monitor_phase3.sql` (both live).

**What it does.** An accessibility service takes a screenshot every 15 s while the TV is on and examines it in memory: black? changing?
and **does it show explicit exposure?** The detector is the Mac's NudeNet 320n model, bundled in the APK and checked against its pinned hash,
run with ONNX Runtime on 2 threads, with the Mac's own post-processing and 0.80 threshold (`Postprocess`). The frame is then discarded.
Only when a frame is flagged is a picture kept, for as long as it takes to: scale it to at most 1280 wide, **blur it like the Mac's RED frames**
(`Blur`, radius width/75), JPEG-encode the blurred pixels (quality 80), **encrypt it** for Dad's offline key and the approved browser keys
(`Egf2`, `Recipients`), upload the ciphertext, and record the flag through `eg_onn_flag`. Every 5 minutes it sends counts and the detector's
self-test numbers to `eg_onn_heartbeat`; **the server** decides whether the detector is healthy (it compares the numbers with the Mac's).

**What it deliberately does not do.** No suggestive tier (the Mac's CLIP pass does not fit this box): exposure only. No web access (phase 4),
no `WRITE_SECURE_SETTINGS` (it never re-enables itself), no self-update (manual ADB installs), no logging of anything, no files written, one
permission (INTERNET), one server host (a constant in `Config.java`). Un-blurred pixels never leave the method that blurs them; the upload queue
holds ciphertext only, in memory, at most 10 items and 12 minutes.

**End-to-end self-test.** An empty file named `selftest-flag`, pushed over ADB into the app's folder during an install session, makes the service send ONE
synthetic test flag (label `ONN_TEST`: a yellow dashboard row, no email) through the whole blur, encrypt, upload and record path. The picture is drawn in code
(`TestFrame`), never a screenshot. Needs `supabase/onn_monitor_phase3b.sql`.

**Telemetry.** ONNX Runtime's Android package registers a telemetry ContentProvider. This app never merges that manifest, the build **removes the
13 telemetry classes** from the library jar and **fails** if any trace is left in the result, and the detector also sets `ORT_DISABLE_TELEMETRY`
and calls `setTelemetry(false)`. The router's deny log would show any attempt.

**Honest limits.** The counts and the self-test numbers come from the box, so a modified app could report anything: detection, not proof.
DRM video comes back black and is reported as such. The detector's recall on this box's content is unmeasured.

## 0.3.0: YouTube TV black-frame exemption (design: `docs/ONN-MEDIA-SESSION-ADDENDUM.md`; server: `supabase/onn_media_exempt.sql`)
YouTube TV video is copy-protected, so the screenshot of it is black. When a frame is black, YouTube TV is the foreground app, **and YouTube TV's own media
session says it is PLAYING**, the frame is counted in `black_exempt` and the title is encrypted (same `Egf2` envelope and recipients as a flagged frame,
object name `onn-title/<UTC>+00:00_title.enc` as the additional data) and sent to `eg_onn_title`. The server honours `black_exempt` only if `listener_ok` is true
and an encrypted record arrived in the beat window; otherwise the frames count as black exactly as before. **Every other app (SmartTube, Jellyfin, the browser, the
home screen) is never excused.**
- `MediaListener`: an EMPTY notification-listener shell. Android requires one before an app may read media sessions. It overrides no callback, so it never receives a
  notification. The app cannot enable it; the ADB install step does (`cmd notification allow_listener com.eyeguard.onn/com.eyeguard.onn.MediaListener`).
- `MediaProbe`: reads only the session whose package is exactly YouTube TV (all others are skipped by package name before anything about them is read) and the title only while PLAYING.
- `MediaFacts`: the rules (pure JDK, tested in `test/.../MediaFactsTest.java`). `TitleUploader`: ciphertext only, in memory, at most 5 items and 12 minutes.
- Heartbeat gains `black_exempt`, `titles_sent` (numbers) and `listener_ok` (flag). The manifest now has two services; the build fails on any other component.
- Titles are read in the dashboard (`docs/dashboard.js`, panel "TV: what YouTube TV was playing") by the same per-device key that opens review images (`EGViewer.decryptTitle`).
- Plain-JVM test: `javac --release 11 ... MediaFacts.java FrontTracker.java MediaFactsTest.java`. Not compiled here: Agent IT's build container compiles the Android classes (`build-phase3.sh`).

## 0.3.1: front app follows window changes; two diagnostic counts
In 0.3.0 the exemption never engaged on the real box (2026-11-30: 19 black frames while playing, 0 excused). Suspected, not proven: "foreground app" was the
package of the latest accessibility event of any kind, so a background content update from another app replaced YouTube TV. For the exemption only, 0.3.1 moves the
front app on **window changes** only. A system pop-up that reports a window change can still take it; then nothing is excused. Two new heartbeat counts,
`black_front` and `black_playing`, show which half fails (server: `supabase/onn_black_facts.sql`). Screensaver detection and the flag email are unchanged.

## 0.3.2: usage access decides the app on screen
0.3.1 on the real box (2026-11-30): 33 black frames while playing, `black_playing` 33, `black_front` 0. Accessibility events do not say YouTube TV is on
screen. 0.3.2 asks Android (`FrontProbe` + `FrontTracker`): the activity most recently brought to the front and not since paused. It needs the usage-access
permission, which only the ADB step grants:

    adb shell appops set com.eyeguard.onn GET_USAGE_STATS allow
    adb shell appops get com.eyeguard.onn GET_USAGE_STATS        # must say allow

It is read only right after a black frame, only compared with YouTube TV, and never stored or sent. Without it, nothing is excused. No SQL change.

## 0.4.0: tamper facts (the box is rooted; design `docs/ONN-ROOTED-TAMPER-EVIDENCE.md`; server `supabase/onn_tamper_state.sql`)
After each heartbeat `TamperReport` sends `TamperFacts` to `eg_onn_state`: boot state and flash lock, Magisk version, `su`, the one Magisk setting, hashes of
the APK and config file, debugging and developer switches, VPN and private DNS, enabled accessibility services, listener and usage access, enabled app names,
boot counter, uptime, sequence number and the last reply code. Two new permissions (`QUERY_ALL_PACKAGES`, `ACCESS_NETWORK_STATE`) and one command
(`/system/bin/getprop`). All of it can be faked by root. **Run Dad's SQL first, install, then `select * from public.eg_onn_set_baseline();`.**

## Files
- `src/com/eyeguard/onn/`: `GuardService` (loop), `Detector` (model + self-test), `Postprocess`, `FlagFrame` + `Blur`, `Egf2` + `Recipients`
  (generated by `tools/gen_onn_recipients.py`), `FlagName`, `FlagUploader`, `Heartbeat`, `FrameStats`, `Config`.
- `build-phase3.sh`: the unsigned APK from raw SDK tools in Agent IT's network-less, hash-pinned container (needs `/pins`: the pinned ONNX Runtime
  pieces and the model). `build.sh` is the legacy phase 2 (0.1.0) build and refuses to run.
- `test/`: plain-JVM tests (not in the APK): `Egf2Test`, `FramePrepTest`, `TitleFactsTest`.

## Device config (pushed over ADB at install; never committed)
`/sdcard/Android/data/com.eyeguard.onn/files/onn-config.json`: `{"token":"<64 hex>","anon_key":"<publishable key>"}`.

## Build, sign, install (Jonah present for the last two)
1. Agent IT builds `onn-guard-unsigned.apk` (`build-phase3.sh`) from a pinned commit and records its hashes (`BUILD-PHASE3.txt`).
2. Jonah signs it on his Mac (key never leaves the Mac), certificate sha256 `9ec032db...0162`.
3. **Dad approves the build in `onn_approved` INCLUDING its model hash, BEFORE it is installed** (see the commented insert in `onn_monitor_phase3.sql`),
   or the first heartbeat raises the "nobody approved" email.
4. ADB session (Agent IT's runbook): temporary firewall rule, install over 0.1.0 (`adb install -r --no-incremental`), push the config if needed,
   confirm the service is still enabled, tests, close out.
