# Onn video loopback test (throwaway, not part of EyeGuard)
Question: can `vdin1` -> `/dev/video12` see hardware-decoded video that screenshots show as black, without stutter?
Nothing here is installed, deployed or run automatically. Output is numbers only; no picture is written or sent.

## Before running (all required)
1. Jonah says go and is at the TV. 2. Dad has been told: granting Shell root raises a tamper alert, as it should.
3. Know the risk: this drives a vendor video driver that has not been tried on this box. Playback could glitch or freeze,
   or the box could restart. After a restart the root report has never been seen to start by itself (possible alert).
4. Never run it while copy-protected video (YouTube TV, Netflix) is playing.

## Build (static, 32-bit ARM; any of these)
    armv7a-linux-androideabi34-clang -O2 -Wall -Wextra -static -o vdingrab vdingrab.c     # Android NDK
    arm-linux-gnueabihf-gcc -O2 -Wall -Wextra -static -o vdingrab vdingrab.c

## Run (ADB; temporary rule as usual; Jonah sets Shell to Allow in Magisk)
    adb push vdingrab /data/local/tmp/ && adb shell chmod 755 /data/local/tmp/vdingrab
    adb shell /data/local/tmp/vdingrab selftest
    adb shell su -c '/data/local/tmp/vdingrab info'
Stop here if the driver name does not contain `amlvideo`. Then, each time with a bright daylight scene:

| Scene | Command (inside `su -c`) |
|---|---|
| home screen (control, must be lit) | `vdingrab snap 3 2` |
| Jellyfin 1080p | `vdingrab snap 6 5` (stop if Jonah sees any glitch) |
| Jellyfin 4K Dolby Vision | `vdingrab snap 6 5` |
| SmartTube | `vdingrab snap 6 5` |
| best of the above | `vdingrab stream 6 5` |

Pass: `lit` is high on the daylight scene and `changed=yes` while it plays.

## Stutter (only if it passes), on the 4K title
Read the counters, play 3 minutes with nothing running, read again; then 3 minutes during `vdingrab snap 12 15`, read again.

    adb shell su -c 'dumpsys SurfaceFlinger | grep -i "missed frame"; grep -H . /sys/class/video/*drop* /sys/module/aml_media/parameters/vdin_drop_cnt'
Which counter reflects dropped VIDEO frames is not confirmed, so Jonah's eyes count too: any visible glitch is a fail.
Rule (Jonah): more dropped frames than the quiet run, or any change in picture quality, means this route is dropped.

## Close out
`adb shell rm /data/local/tmp/vdingrab`; Magisk: Shell back to **Deny** (do not delete the entry: Dad's baseline holds it as denied);
USB debugging and Developer options off; temporary rule removed.
