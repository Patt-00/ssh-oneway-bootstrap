#!/usr/bin/env bash
# CachyOS side (run ONLY on CachyOS): generate ~/.ssh/config.d/oneway.conf
# entries for enrolled one-way devices from live Tailscale status.
# Devices are listed in ~/.config/cachyos-oneway/devices.tsv :
#   alias<TAB>tailscale-hostname<TAB>ssh-user<TAB>port
set -euo pipefail

KEY="$HOME/.ssh/id_ed25519_cachyos_to_devices"
DEVICES="${1:-$HOME/.config/cachyos-oneway/devices.tsv}"
OUT="$HOME/.ssh/config.d/oneway.conf"

[[ -f "$KEY" ]] || { echo "Missing dedicated key: $KEY" >&2; exit 1; }
[[ -f "$DEVICES" ]] || { echo "Missing devices file: $DEVICES (see devices.example.tsv)" >&2; exit 1; }
command -v tailscale >/dev/null || { echo "tailscale CLI not found on CachyOS" >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"
# Make sure ~/.ssh/config includes the generated file (once).
touch "$HOME/.ssh/config"
if ! grep -qx 'Include config.d/oneway.conf' "$HOME/.ssh/config"; then
  TMP_CFG="$(mktemp)"
  { printf 'Include config.d/oneway.conf\n'; cat "$HOME/.ssh/config"; } > "$TMP_CFG"
  mv "$TMP_CFG" "$HOME/.ssh/config"
  chmod 600 "$HOME/.ssh/config"
fi
TMP="$(mktemp)"
printf '# BEGIN cachyos-oneway generated - do not edit by hand\n' > "$TMP"

while IFS=$'\t' read -r alias tsname user port || [[ -n "${alias:-}" ]]; do
  [[ -z "${alias:-}" || "$alias" == \#* ]] && continue
  port="${port:-22}"
  ip="$(tailscale status --json | python3 -c '
import json,sys
want=sys.argv[1]
d=json.load(sys.stdin)
candidates=[d.get("Self",{})]+list(d.get("Peer",{}).values())
for p in candidates:
    if p.get("HostName")==want or str(p.get("DNSName","")).split(".")[0]==want:
        ips=p.get("TailscaleIPs") or []
        if ips: print(ips[0])
        break
' "$tsname")"
  if [[ -z "$ip" ]]; then
    printf '  skip %-20s (not on tailnet as %s)\n' "$alias" "$tsname" >&2
    continue
  fi
  cat >> "$TMP" <<EOF
Host $alias
    HostName $ip
    User $user
    Port $port
    IdentityFile $KEY
    IdentitiesOnly yes
    UserKnownHostsFile ~/.ssh/known_hosts_cachyos_to_devices
    ConnectTimeout 10

EOF
  printf '  %-20s -> %s (%s@%s)\n' "$alias" "$tsname" "$user" "$ip" >&2
done < "$DEVICES"

printf '# END cachyos-oneway generated\n' >> "$TMP"
chmod 600 "$TMP"
mv "$TMP" "$OUT"
printf 'Wrote %s - test with: ssh <alias> hostname\n' "$OUT"
