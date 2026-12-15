#!/usr/bin/env bash
# One-way SSH bootstrap for Linux targets: CachyOS -> this machine only.
# Installs OpenSSH server (key-only, single user), source-locked firewall,
# optionally Tailscale. No credential for CachyOS is placed on this machine.
set -euo pipefail

CACHYOS_PUBLIC_KEY='ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPdI0fH+VO797tDyQtLXgFdFtheeWvQ+0CUmwJtaoTWh cachyos-to-devices'
CACHYOS_FINGERPRINT='SHA256:MLtdcGPDSCrs2+arMM2lI7k8faQtoDwpQUgozHxx6w8'
DEVICE_NAME=""
SSH_USER="${SUDO_USER:-$USER}"
ALLOWED_SOURCE=""
SKIP_TAILSCALE=0
SKIP_TAILSCALE_LOGIN=0
DRY_RUN=0
UNINSTALL=0

log() { printf '  %s\n' "$*"; }
step() { printf '\n==> %s\n' "$*"; }
warn() { printf '  WARN: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --device-name) DEVICE_NAME="$2"; shift 2 ;;
    --user) SSH_USER="$2"; shift 2 ;;
    --allowed-source) ALLOWED_SOURCE="$2"; shift 2 ;;
    --skip-tailscale) SKIP_TAILSCALE=1; shift ;;
    --skip-tailscale-login) SKIP_TAILSCALE_LOGIN=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) grep '^#' "$0" | sed 's/^# //'; exit 0 ;;
    *) die "Unknown argument: $1" ;;
  esac
done

[[ -n "$DEVICE_NAME" ]] || DEVICE_NAME="$(hostname -s | tr 'A-Z' 'a-z' | tr -cd 'a-z0-9-')"
[[ "$DEVICE_NAME" =~ ^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$ ]] || die "Device name '$DEVICE_NAME' is not DNS-safe."
[[ "$DEVICE_NAME" != "cachyos" ]] || die "Device name must not be cachyos."

if [[ "$DRY_RUN" == 1 ]]; then
  step "Dry run (no changes)"
  log "user=$SSH_USER device=$DEVICE_NAME key=$CACHYOS_FINGERPRINT"
  command -v sshd >/dev/null && log "sshd present: $(command -v sshd)" || log "sshd not installed yet"
  command -v tailscale >/dev/null && log "tailscale present" || log "tailscale not installed yet"
  exit 0
fi

# shellcheck disable=SC2016
if [[ $EUID -ne 0 ]]; then
  die "Run with sudo: sudo bash install-linux.sh  (user-level access cannot install services/firewall)"
fi
id "$SSH_USER" >/dev/null 2>&1 || die "Local user '$SSH_USER' does not exist."

SUDO=""
command -v sudo >/dev/null && SUDO="sudo"

# ---------- package manager ----------
install_packages() {
  local pkgs=("$@")
  if command -v pacman >/dev/null; then
    pacman -Sy --needed --noconfirm "${pkgs[@]}"
  elif command -v apt-get >/dev/null; then
    apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
  elif command -v dnf >/dev/null; then
    dnf install -y "${pkgs[@]}"
  elif command -v yum >/dev/null; then
    yum install -y "${pkgs[@]}"
  else
    die "No supported package manager (pacman/apt/dnf) found."
  fi
}

# ---------- uninstall ----------
if [[ "$UNINSTALL" == 1 ]]; then
  step "Uninstall"
  rm -f /etc/ssh/sshd_config.d/99-cachyos-oneway.conf
  AK="$(getent passwd "$SSH_USER" | cut -d: -f6)/.ssh/authorized_keys"
  if [[ -f "$AK" ]]; then
    grep -vF "$CACHYOS_PUBLIC_KEY" "$AK" > "$AK.tmp" || true
    mv "$AK.tmp" "$AK"; chmod 600 "$AK"; chown "$SSH_USER:$(id -gn "$SSH_USER")" "$AK" || true
  fi
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw delete allow in on tailscale0 from "$ALLOWED_SOURCE" to any port 22 proto tcp 2>/dev/null || true
  fi
  if [[ -f /etc/ssh/sshd_config.cachyos-oneway.bak ]]; then
    cp -a /etc/ssh/sshd_config.cachyos-oneway.bak /etc/ssh/sshd_config || true
  fi
  systemctl restart sshd 2>/dev/null || systemctl restart ssh 2>/dev/null || true
  log "Uninstall complete (binaries left installed)."
  exit 0
fi

# ---------- install ----------
step "Packages: openssh"
if command -v pacman >/dev/null; then install_packages openssh
elif command -v apt-get >/dev/null; then install_packages openssh-server
else install_packages openssh-server || install_packages openssh; fi

TAILSCALE_IP=""
if [[ "$SKIP_TAILSCALE" == 0 ]]; then
  step "Tailscale"
  if ! command -v tailscale >/dev/null; then
    if command -v pacman >/dev/null; then install_packages tailscale
    else curl -fsSL https://tailscale.com/install.sh | sh; fi
  fi
  systemctl enable --now tailscaled 2>/dev/null || true
  AUTHKEY="${TS_AUTHKEY:-}"
  if [[ -z "$AUTHKEY" && "$SKIP_TAILSCALE_LOGIN" == 0 ]]; then
    if [[ -t 0 ]]; then read -rsp "Tailscale auth key (leave empty for browser sign-in): " AUTHKEY || true; printf '\n'; fi
  fi
  if [[ "$SKIP_TAILSCALE_LOGIN" == 1 ]]; then
    warn "SkipTailscaleLogin: installed but not joined."
  elif [[ -n "$AUTHKEY" ]]; then
    tailscale up --hostname="$DEVICE_NAME" --accept-routes=false --accept-dns=false --authkey="$AUTHKEY" >/dev/null
  else
    tailscale up --hostname="$DEVICE_NAME" --accept-routes=false --accept-dns=false || true
  fi
  AUTHKEY=""
  TAILSCALE_IP="$(tailscale ip -4 2>/dev/null | head -n1 || true)"
  [[ "$TAILSCALE_IP" =~ ^100\. ]] && log "Tailscale IP $TAILSCALE_IP" || TAILSCALE_IP=""
fi

if [[ -z "$ALLOWED_SOURCE" && -n "$TAILSCALE_IP" ]]; then
  ALLOWED_SOURCE="$(tailscale status --json 2>/dev/null | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)
    for p in d.get("Peer",{}).values():
        if p.get("HostName")=="cachyos" or str(p.get("DNSName","")).startswith("cachyos."):
            print(p["TailscaleIPs"][0]); break
except Exception: pass
' || true)"
fi
if [[ -z "$ALLOWED_SOURCE" ]]; then
  ALLOWED_SOURCE="$(ip route show default 2>/dev/null | awk '{print $3; exit}')"
  [[ -n "$ALLOWED_SOURCE" ]] && warn "No tailscale peer 'cachyos'; using default gateway $ALLOWED_SOURCE as allowed source (LAN/test mode)."
fi
[[ "$ALLOWED_SOURCE" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "Allowed source is empty/invalid. Pass --allowed-source <CachyOS IP>."

step "sshd key-only config for user $SSH_USER"
mkdir -p /etc/ssh/sshd_config.d
BACKUP=/etc/ssh/sshd_config.cachyos-oneway.bak
[[ -f "$BACKUP" ]] || cp -a /etc/ssh/sshd_config "$BACKUP" 2>/dev/null || true
cat > /etc/ssh/sshd_config.d/99-cachyos-oneway.conf <<EOF
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers $SSH_USER
EOF
if ! sshd -t 2>/dev/null; then
  warn "sshd rejected drop-in without Include support; appending managed block to sshd_config instead."
  rm -f /etc/ssh/sshd_config.d/99-cachyos-oneway.conf
  cat >> /etc/ssh/sshd_config <<EOF
# BEGIN cachyos-oneway-ssh
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers $SSH_USER
# END cachyos-oneway-ssh
EOF
fi
sshd -t || die "sshd config validation failed (see above)."

step "CachyOS public key"
HOME_DIR="$(getent passwd "$SSH_USER" | cut -d: -f6)"
SSH_DIR="$HOME_DIR/.ssh"
install -d -m 700 -o "$SSH_USER" -g "$(id -gn "$SSH_USER")" "$SSH_DIR"
touch "$SSH_DIR/authorized_keys"
grep -qxF "$CACHYOS_PUBLIC_KEY" "$SSH_DIR/authorized_keys" || printf '%s\n' "$CACHYOS_PUBLIC_KEY" >> "$SSH_DIR/authorized_keys"
chmod 600 "$SSH_DIR/authorized_keys"
chown "$SSH_USER:$(id -gn "$SSH_USER")" "$SSH_DIR" "$SSH_DIR/authorized_keys"

step "sshd service"
if systemctl cat sshd >/dev/null 2>&1; then SVC=sshd; else SVC=ssh; fi
systemctl enable "$SVC" >/dev/null 2>&1 || true
systemctl restart "$SVC"

step "Firewall source lock ($ALLOWED_SOURCE)"
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow in on tailscale0 from "$ALLOWED_SOURCE" to any port 22 proto tcp comment 'CachyOS one-way SSH' || true
elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-rich-rule="rule family='ipv4' source address='$ALLOWED_SOURCE' port protocol='tcp' port='22' accept" >/dev/null || true
  firewall-cmd --reload >/dev/null || true
else
  warn "No active ufw/firewalld detected; ensure your firewall allows TCP/22 only from $ALLOWED_SOURCE."
fi

mkdir -p /var/lib/cachyos-oneway
cat > /var/lib/cachyos-oneway/result.json <<EOF
{"deviceName":"$DEVICE_NAME","sshUser":"$SSH_USER","allowedSource":"$ALLOWED_SOURCE","tailscaleIp":"$TAILSCALE_IP","cachyosKeyFingerprint":"$CACHYOS_FINGERPRINT"}
EOF

printf '\nDONE. From CachyOS run: ssh -i ~/.ssh/id_ed25519_cachyos_to_devices %s@%s\n' "$SSH_USER" "${TAILSCALE_IP:-$DEVICE_NAME}"
printf 'Reverse direction (this machine -> CachyOS) has no key here and must fail.\n'
