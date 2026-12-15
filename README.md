# ssh-oneway-bootstrap

One-install scripts that configure a Windows or Linux machine so that
**only CachyOS can SSH into it** — the target machine gets no credential
for CachyOS and cannot SSH back.

## Security model (one-way)

- A dedicated keypair lives **only on CachyOS**:
  `~/.ssh/id_ed25519_cachyos_to_devices` (private, never committed).
  Only its public key is embedded in the installers in this repo.
- Target: OpenSSH server, **key-only** (`PasswordAuthentication no`),
  one allowed user, CachyOS public key in `authorized_keys`.
- Firewall on target: TCP/22 allowed **only from CachyOS's IP**
  (its Tailscale IP when available).
- Tailscale ACL (manual, admin console): `tag:ssh-source -> tag:oneway-target:22`
  only. See `tailscale/acl.example.hujson`. There is no reverse rule.
- No Tailscale auth keys or private keys are stored in this repository.

## Windows target (one install)

Clone/copy this repo to the target, open PowerShell in the folder, run:

```powershell
.\install-windows.ps1
```

- If you are not Administrator, it asks once via UAC to re-run elevated.
  - With `-NoElevate` it only reports preflight and exits (standard-user test).
- Tailscale: installs if missing (winget, else checksum-verified official
  MSI), then either joins with a browser sign-in (default) or with an auth
  key you paste at the prompt / pass via `$env:TS_AUTHKEY` (single-use,
  short-lived keys recommended; never commit one).
- OpenSSH Server capability, hardened sshd_config (backup kept),
  source-locked firewall rule (the broad default OpenSSH rule is disabled),
  summary written to `C:\ProgramData\CachyOS-OneWaySSH\result.json`.

Useful switches: `-SkipTailscale`, `-SkipTailscaleLogin`,
`-AllowedSource <IP>`, `-SshUser <user>`, `-DeviceName <name>`,
`-DryRun`, `-Uninstall` (`-DisableSshdOnUninstall`, `-RemoveTailscaleOnUninstall`).

ExecutionPolicy: run with
`powershell -ExecutionPolicy Bypass -File .\install-windows.ps1`
from a saved file (the script self-elevates correctly from a file).

## Linux target (one install)

```sh
sudo bash install-linux.sh
# optional: sudo TS_AUTHKEY=... bash install-linux.sh --device-name lab-linux01
```

Options: `--device-name`, `--user`, `--allowed-source`,
`--skip-tailscale`, `--skip-tailscale-login`, `--dry-run`, `--uninstall`.

## CachyOS side (once)

```sh
cp config/devices.example.tsv ~/.config/cachyos-oneway/devices.tsv   # fill in devices
bash cachyos/sync-oneway-hosts.sh                                    # generates ~/.ssh/config.d/oneway.conf
ssh <alias> hostname                                                 # test
```

Re-run the sync script whenever a tagged device joins/changes.
Reverse check (must fail): from the target, `ssh patt@<cachyos-tailscale-ip>`.

## VM testing (Windows)

See `tests/vm-windows.md`. Never test first on a machine with real work:
clone/snapshot first, test admin + standard-user scenarios, revert.

## Limits

- A **standard user without elevation** cannot do a full install
  (Tailscale, OpenSSH Server, and firewall rules are machine-wide).
  The installer detects this and stops cleanly (exit code 2 with
  `-NoElevate`, or after a declined UAC prompt).
- School/managed PCs with Group Policy/AppLocker may block scripts or
  installers regardless of account type; the preflight output
  (`-DryRun` / log) shows whether it is ExecutionPolicy, elevation, or policy.
- Joining Tailscale always needs an identity step: interactive browser
  sign-in (default) or a one-time auth key supplied at install time.
