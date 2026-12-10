#!/bin/sh
# Forced command for the agent's server key on the router: one named, read-only health check (BusyBox ash).
# The requested name is only ever compared in `case`. No monitor log text is passed through (the phone monitor's log
# names sites), and no config file is ever printed.
set -f -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C

case "${SSH_ORIGINAL_COMMAND-}" in
  list) printf '%s\n' list time procs hashes services watcher-log counts config-stat tunnel ;;
  time) date; uptime ;;
  procs) ps w | grep -E 'eyeguard-(phone|router-watcher|dnsnet)\.py|connlog\.sh' | grep -v grep ;;
  hashes) sha256sum /usr/bin/eyeguard-phone.py /usr/bin/eyeguard-router-watcher.py /usr/bin/eyeguard-dnsnet.py /usr/bin/connlog.sh \
      /etc/init.d/eyeguard-phone /etc/init.d/eyeguard-phone-jada /etc/init.d/eyeguard-router-watcher /etc/init.d/eyeguard-dnsnet /etc/init.d/connlog ;;
  services)
    for s in eyeguard-phone eyeguard-phone-jada eyeguard-router-watcher eyeguard-dnsnet connlog; do
      e=disabled; "/etc/init.d/$s" enabled >/dev/null 2>&1 && e=enabled; echo "$s $e"; done ;;
  watcher-log)
    logread | awk '
      BEGIN { n = split("supabase writes recovered|supabase write FAILING|connlog problems|jada-phone problems|network-monitor problems|script hash mismatch|hash mismatch|eyeguard-phone.py is not running|check raised|active, checking every", p, "|") }
      index($0, "[router-watcher]") { for (i = 1; i <= n; i++) if (index($0, p[i])) { print $1, $2, $3, $4, p[i]; break } }' | tail -40 ;;
  counts)   # numbers only
    echo "log lines from the phone monitor: $(logread | grep -c '\[eyeguard-phone\]')"
    echo "log lines from the router watcher: $(logread | grep -c '\[router-watcher\]')" ;;
  config-stat) ls -ln /etc/eyeguard/phone.json /etc/eyeguard/phone-jada.json /etc/eyeguard/router_baseline.json ;;
  tunnel)   # seconds since each peer's last handshake; no keys or addresses
    now=$(date +%s); awg show all latest-handshakes | awk -v now="$now" '{ print $1, "peer", NR, ($NF > 0 ? now - $NF : "never") }' ;;
  *) echo "unknown check; ask for: list" >&2; exit 64 ;;
esac
