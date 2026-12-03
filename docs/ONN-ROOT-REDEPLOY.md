# Onn: backup, redeploy and the effect of rooting (design note, docs only)

⚠️ **Rooting the box REDUCES COVERAGE.** It needs approval from BOTH Jonah and Dad before anything is unlocked. Merging this note is
**not** that approval: it records the preparation and the risks. Nothing on the box was changed.

## 1. What is on the box (read over ADB, 2026-12-03)
| Item | Value |
|---|---|
| Box | onn 4K Pro (jarvis2), Android 14, build URO3.260203.035.A1, patch 2026-06-01 |
| Boot state | bootloader locked, verified boot `green`, `sys.oem_unlock_allowed=0` |
| App | `com.eyeguard.onn` 0.3.2 (code 7), installed APK sha256 `4fc8101b...0144135`, identical to the signed file on the Mac |
| Signer | certificate sha256 `9ec032db...0162` (README); model sha256 `c15d8273...1f0f` (inside the APK) |
| Grants | accessibility `GuardService` on; notification listener `MediaListener` allowed; appops `GET_USAGE_STATS`, `ACCESS_RESTRICTED_SETTINGS` = allow |
| Not used | no device admin or device owner, no battery exemption entry, no autostart (Android restarts the accessibility service) |
| Config | `onn-config.json` (136 bytes): device token and publishable key. **Not read or copied.** |

Backup on the Mac: `~/AndroidSigning/onn-backup-2026-12-03/` (0.3.2 and 0.3.1 signed APKs, `SHA256SUMS`, `device-state.txt` with grants,
app versions and disabled packages). No secrets in it. The app keeps nothing else that needs restoring: its queues are memory only.

## 2. Identity and keys
- The server knows the box only by the **device token** (hash in `onn_auth`). No MAC, serial or Android ID is stored.
- Reinstalling the **same signed APK** needs no signing key and no new `onn_approved` row.
- Token: Jonah saved it in Vaultwarden at install. After a wipe that keeps the box locked, reuse it. **For a rooted box, make a new one**
  (README format), and Dad adds the new hash and deletes the old row. Never print it or leave it in a file.
- Recipients (who can open flagged frames) are compiled into the APK. Nothing to restore.

## 3. Server and dashboard during the swap
No code or schema change. Expected emails, all true, so tell Dad beforehand instead of muting anything:
| When | Email |
|---|---|
| 15 min after the last beat | "TV monitor STOPPED reporting", then an all-clear on return |
| Listener not allowed while beating | "media listener is OFF" after 3 min (avoid: grant it before enabling the service) |
| Build/signer/model not approved | "running a build nobody approved" |
The downtime stays visible as a gap in `onn_beats` and in the incident log. Do not clear it.

Router: the `onn-*` rules, VPN policy, DHCP and the Jellyfin rule list both `00:05:1b:68:16:68` (adapter) and `e4:fa:e4:ad:6a:36`
(built-in), checked 2026-12-03. **Stay wired**: Wi-Fi would use a third address that no rule knows. AdGuard and the network monitor key on
192.168.10.211.

## 4. Redeploy runbook (NOT yet tested on a wiped box)
Before: Dad's written approval; Dad told the window; token available in Vaultwarden; `sha256sum -c SHA256SUMS` passes.
1. Finish Android setup on the wired adapter. Confirm address 192.168.10.211.
2. Jonah: enable Developer options and USB debugging. Temporary router rule (Mac to Onn, TCP 5555). Accept the new ADB prompt on the TV.
3. `adb install --no-incremental onn-guard-032-signed.apk`
4. Create `/sdcard/Android/data/com.eyeguard.onn/files/`; Jonah writes `onn-config.json` with hidden input, pushes it, deletes the local copy.
5. `adb shell cmd notification allow_listener com.eyeguard.onn/com.eyeguard.onn.MediaListener`
6. `adb shell appops set com.eyeguard.onn GET_USAGE_STATS allow`
7. `adb shell appops set com.eyeguard.onn ACCESS_RESTRICTED_SETTINGS allow`
8. Last, enable the accessibility service (TV Settings > Accessibility), and read steps 5 to 8 back.
9. Restore the other apps and the disabled setup wizard and stock launcher (media-stack, Agent IT; list in `device-state.txt`).
10. **Proof:** (a) router shows `onn-supa:` from the box within 6 min; (b) Dad sees a new `onn_beats` row, version 0.3.2,
    `succeeded` = `analysed` = 20, `selftest_ok` true, `listener_ok` true; (c) push an empty `selftest-flag` file and Dad sees one yellow
    `onn-test` row and can open it. That row sends **no email**. To prove email delivery, Jonah switches the service off for over
    3 min (Dad told first): "monitor service was switched OFF" must reach Dad and Jada, then the all-clear.
11. Close out: remove the temporary rule, USB debugging off, `adb disconnect`.

### Things that can block a fast redeploy
- **Setup wizard:** AdGuard blocks several Google setup and connectivity names for this IP. A freshly reset box may stall at setup.
  Agent IT should decide the temporary handling before the wipe, not during it.
- **Accounts and logins** (YouTube TV, Jellyfin, SmartTube) are lost. The box has no Google account today.
- **Unlocking may not be possible:** `sys.oem_unlock_allowed=0` today. Whether this model unlocks at all is unverified.
- **Widevine:** unlocking commonly lowers the DRM level, which can degrade or break YouTube TV. Unverified for this box.
- **The config step needs Jonah** (token) and the grants need an ADB session.

## 5. A rooted box: what changes
Today the box is detection, not prevention: the app can be switched off, and the server notices. Its reports are still those of an
unmodified, signed app on a locked system. **Root removes that.** Whoever holds root can, without stopping the heartbeat:
feed the app a blank or old picture, patch the app or its model while it reports the approved hashes, read the token and send beats from
somewhere else, or hide root from the app (Magisk is built to do that). Heartbeat-loss alerts do not catch any of these.

| Control | What it catches | Limit |
|---|---|---|
| Heartbeat, service-off, drift alerts (existing) | off, killed, honest rebuild | self-reported |
| App reports bootloader/root/Magisk state | careless tampering | trivially faked; never treat "clean" as proof |
| Hardware key attestation verified by the server | unlocked bootloader (reported by hardware) | proves unlocked, not what root then does; unverified on this box |
| Router cross-check: beats must come from the TV's address while it shows traffic | beats sent from elsewhere | not a screen check |
| Router monitor (unchanged) | DNS names and connections | sees no pixels; VPN or DoH on the box hides names (attempts alert) |
| Server-chosen test picture, result checked | a detector that was removed or replaced crudely | root can pass the real test and blank the real screen |

**Recommendation:** keep the box locked. No control above restores what a locked box gives. If root is still wanted, state in the approval
that TV screen monitoring becomes advisory, and keep router coverage unchanged.

**A stronger option that needs no root:** device owner (`dpm set-device-owner`) can be set only on a box with no accounts, typically right
after a reset, and could stop the app being uninstalled or its data cleared. The app has no device-admin receiver, so this needs a new
build, Dad's approval, and a test that Android TV supports it. A second Android user (`new_user`, id 10) exists today and would have to go.

## Needs
- **Dad:** decide on rooting (approve or not, by GitHub review or comment); nothing is to be unlocked or wiped before that.
- **Jonah:** confirm the signing key and the token are recoverable without the box.
