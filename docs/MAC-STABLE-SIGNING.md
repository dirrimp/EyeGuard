# Mac: blind reminder, program fingerprint, and a permanent signature (2026-12-11)

## Dad: the short version
On 10 December the Mac's EyeGuard lost permission to see the screen and stayed blind about a day. The server mails that **once**.

This does three things:
1. **Reminds you every 3 hours** while the Mac is awake and still cannot see.
2. **Signs the app with our own certificate**, so rebuilding it should no longer lose the permission.
3. **Tells you when the program that runs the monitor changes.** This is needed because of number 2.

**The trade-off, which needs your yes.** Today, replacing the EyeGuard program loses the permission, so the monitor reports itself blind. After
number 2, someone who can use the certificate could replace it and keep the permission. Number 3 is the replacement warning. It is weaker in one
way: it is sent by software on the Mac, which someone with full control of the Mac could make lie.

**Question: do you approve this? Please answer yes or no in a comment on the pull request, from your own account.**

## What it does not claim
- Why the permission was lost on 10 December is **not known**. Number 2 stops rebuilds from causing it; number 1 covers every other cause.
- The fingerprint report reads the first process started exactly as the launch agent starts the monitor; a deliberate decoy started the same way could satisfy it.
- Signing has run on Jonah's Mac on a copy of the app. Whether the permissions survive a later rebuild has not been seen.

## Order of rollout
1. **Dad** runs `supabase/mac_blind_repeat.sql` and `supabase/mac_agent_build.sql`. Every result column should be `true`.
2. **Dad** merges. The Mac updates itself; **Jonah checks the eye is still green** (the last loss showed up on an update restart).
3. A few minutes later **Dad** runs `select * from public.eg_agent_build_set_baseline();`. Jonah confirms the value equals the `CDHash=` line of
   `codesign -dvvv /Applications/EyeGuard.app/Contents/Resources/python/bin/python3.12`. If it differs, stop: the report is wrong.
4. **Jonah makes the certificate and tries it on a copy** (nothing live changes):
   - Keychain Access > Certificate Assistant > Create a Certificate. Name `EyeGuard Signing`, type Self-Signed Root, certificate type Code Signing.
   - ```
     git clone --depth 1 https://github.com/dirrimp/EyeGuard ~/eg-signtest/repo && cd ~/eg-signtest/repo
     ditto /Applications/EyeGuard.app ~/eg-signtest/EyeGuard.app && ./deploy/sign_bundle.sh ~/eg-signtest/EyeGuard.app
     ```
   - When the keychain asks, choose **Allow**, not "Always Allow", so every future signing asks again.
   - It must print two `ok:` lines naming a certificate. If it says no identity was found, open the certificate, Trust, set Code Signing to
     Always Trust, and run it again. Anything else: stop. Then `rm -rf ~/eg-signtest/EyeGuard.app` (keep `repo` for step 5).
   - Tested on Jonah's Mac 2026-12-11: both `ok:` lines.
5. **Switch over, after telling Dad** (the Mac is unmonitored until the last line is done):
   ```
   cd ~/eg-signtest/repo && git pull
   ditto /Applications/EyeGuard.app "$HOME/Library/Application Support/EyeGuard/EyeGuard-bundled.app"
   ./deploy_bundle.sh
   ```
   Re-grant as it prints (Screen Recording for the app and `python3.12`, Accessibility for `python3.12`), restart, check the eye is green.
6. A day later, `codesign --verify --strict /Applications/EyeGuard.app` must print nothing. If it complains, tell Sauron.
7. **Dad** gets "The EyeGuard program on the Mac changed". That is expected here; he runs the baseline line again.

## Later rebuilds
`deploy_bundle.sh` now signs the staged app before it stops anything, and refuses if signing fails. See `docs/BUNDLE-UPDATE.md`. Whether the
permission really survives is proven only by the next real rebuild; check the eye then.

## Undo
Reminder: `select cron.unschedule('eg-check-blind-repeat');`. Fingerprint: `select cron.unschedule('eg-check-agent-build');` and revoke
`eg_agent_build_report` from `anon`. Signing: run `deploy/harden_codesign.sh` after removing its certificate guard, then re-grant. Removing either
alert again reduces what you get and needs Jonah's and your written approval.
