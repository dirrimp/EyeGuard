# Live trial of the v2 Mac app

The v2 app runs **beside** the live EyeGuard for a few hours. The live one keeps monitoring and alerting as usual.
The trial copy sends nothing to the internet and saves no screen images.

## What it can and cannot prove
- **Tests:** screen capture, detection, text reading, window/address logging, DRM notice, upload queue, heartbeats.
- **Does not test:** the root session watcher, Find My, browser-extension watch (it looks in the empty trial folder),
  the database, the router or the G11.

## Before you start
1. Your Mac is plugged in and has no heavy apps open (it loads a second copy of the detection model, about 1 GB).
2. Get the code (replace COMMIT with the id Sauron gives you):

       git clone --branch sauron/v2 https://github.com/dirrimp/EyeGuard.git ~/eyeguard-trial
       cd ~/eyeguard-trial && git checkout COMMIT

3. System Settings > Privacy & Security > Screen & System Audio Recording (older macOS: Screen Recording): turn **Terminal** on, then quit and reopen Terminal.
   **You must turn it off again at the end.**

## Run it
4. In Terminal: `bash ~/eyeguard-trial/v2/trial/run.sh`
   A second EyeGuard icon appears in the menu bar. Leave the window open.
5. After one minute, check the window for `permission_denied=True` or `capture error`. If you see either, stop (Ctrl-C).

## Use your Mac normally for 2 to 4 hours, and do these once
6. Switch between a few apps and web pages.
7. Play a minute of a protected video (for example Netflix). This also adds one yellow item on the real dashboard.
8. Close the lid for five minutes, then open it.

**Do not test with explicit content or explicit search words.** The live monitor would email both partners.

Stop at once if the Mac gets slow or memory pressure turns red in Activity Monitor.

## Finish
9. Press Ctrl-C in the window. If the second icon stays, run: `pkill -f "eyeguard.menubar --config $HOME/eyeguard-trial-data"`
10. Run: `cd ~/eyeguard-trial && /Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12 -B v2/trial/kit.py summary`
    It prints counts only. Send that to Sauron.
11. **Turn Terminal's screen recording permission off again.**
12. Delete the trial: `rm -rf ~/eyeguard-trial ~/eyeguard-trial-data`
    (The trial folder holds a log of your window titles and addresses. Do not send it to anyone.)

## It passed if
- it ran the whole time, and the summary says `error log: none`;
- the live and v2 counts for each row are close (they capture at slightly different moments, so not identical);
- `calls the v2 app made` includes `eg_heartbeat` many times.
