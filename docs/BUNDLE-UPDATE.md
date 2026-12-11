# Updating the Mac's bundled Python (EyeGuard.app)

When: a dependency pin changes in `requirements-bundle.lock.txt` (e.g. certifi, 2026-12-06). Code changes (`eyeguard/*.py`) do NOT need this;
the deploy watcher ships those. **The Mac is unmonitored from step 4 until step 6 is done. Do it with the lid open, tell Dad first, and
allow about 15 minutes.** Everything before step 4 can be done any time.

Facts this relies on (verified 2026-12-06, the day this was written the hard way):
- The live launch agent is the root-owned `/Library/LaunchAgents/com.eyeguard.monitor.plist`. It runs
  `/Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12 /Library/Application Support/EyeGuard/run_agent.py`.
  Code and config live in `/Library/Application Support/EyeGuard`. `~/Library/Application Support/EyeGuard` is only a build staging area.
- Never create `~/Library/LaunchAgents/com.eyeguard.monitor.plist`. A copy there shadows the real agent. Symptom: `launchctl list` shows
  `-  1`, `agent.err.log` says `No module named 'eyeguard'`, a "went dark" email arrives.
- A new Python binary signed with our certificate should keep Screen Recording and Accessibility (not yet seen across a real rebuild). If the eye
  is gray, re-grant (step 5). The server also mails that the program changed: Dad re-approves it with `eg_agent_build_set_baseline()`.

## Steps
1. In a clone of the repo (if there is none: `git clone https://github.com/dirrimp/EyeGuard ~/EyeGuard`): `cd ~/EyeGuard && git checkout main && git pull`. Check the pin: `grep certifi requirements-bundle.lock.txt`.
2. Prepare the tree. Use the live Python as the source, then remove anything not in the lock file (the live bundle may still carry
   dev packages from before #142):
   ```
   tools/prepare_bundle_python.sh /Applications/EyeGuard.app/Contents/Resources/python
   ```
   If it says `FORBIDDEN in bundle: <pkg>`, uninstall the extras from the scratch copy only (`build_bundle/python/bin/python3.12 -m pip uninstall -y <pkgs>`),
   until `pip freeze` names are a subset of the lock file (plus setuptools), `pip check` is clean, and `import eyeguard.main, eyeguard.detector,
   eyeguard.uploader, eyeguard.capture` works with `build_bundle/python/bin/python3.12`.
3. `./build_bundled_app.sh` (about 1.5 GB, writes `~/Library/Application Support/EyeGuard/EyeGuard-bundled.app`).
   Keep a rollback copy: `cp -R /Applications/EyeGuard.app ~/EyeGuard-previous.app`.
4. `./deploy_bundle.sh`. It first signs the staged app with the `EyeGuard Signing` certificate (`docs/MAC-STABLE-SIGNING.md`). It refuses, before changing anything, if the real plist is missing, a user plist would shadow it, the bundle has
   dev packages, or no bundle was built. Otherwise it stops the agent, swaps the app, restarts the existing agent.
5. Re-grant. System Settings > Privacy & Security > Screen Recording: remove (-) every EyeGuard/python row; add (+, Cmd+Shift+G)
   `/Applications/EyeGuard.app` and `/Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12`. Accessibility: remove and re-add `python3.12`.
   Choose "Later" if macOS offers to quit and reopen. Then `launchctl kickstart -k gui/501/com.eyeguard.monitor`.
6. Verify (all of it):
   - `launchctl list | grep eyeguard.monitor` shows a PID and `0`.
   - Menu bar eye is green (gray = grants not applied; repeat step 5; last resort `tccutil reset ScreenCapture`, then re-add).
   - `python3.12 -B -c "import certifi;print(certifi.__version__)"` (live path) prints the new pin; `pip freeze | grep -i -E "^(transformers|torch|huggingface|tokenizers)"` prints nothing; `pip check` clean.
   - A fresh heartbeat on the dashboard within 5 minutes and no tamper or "monitor offline" email.
7. Rollback if 6 fails: `launchctl bootout gui/501/com.eyeguard.monitor`, `sudo rm -rf /Applications/EyeGuard.app && sudo cp -R ~/EyeGuard-previous.app /Applications/EyeGuard.app`,
   `launchctl bootstrap gui/501 /Library/LaunchAgents/com.eyeguard.monitor.plist`, re-grant (step 5).

## Tested
`tests/test_deploy_bundle.py` runs the real `deploy_bundle.sh` in a scratch HOME with fake `launchctl`, and checks: no launch agent is ever written,
the real plist is bootstrapped, the app is swapped, and each refusal happens before anything is stopped or replaced. Both bugs were also
re-introduced on purpose to confirm the test fails. Not tested: the sudo copy into `/Applications`, Screen Recording grants, and a real
bundle build; those are verified by step 6.
