# Windows VM test plan (Tiny11 / libvirt)

Host VM on CachyOS: libvirt domain `tiny11-test`, disk `~/vm/tiny11/disk.qcow2`,
guest user `test` (local Administrators), hostname `tiny11-test`,
NAT network `default` (guest DHCP normally 192.168.122.131, host/gateway 192.168.122.1).
Existing internal snapshots: `clean-final`, `clean-installed`, `roblox-installed`.

## Safety rules

- VM must be shut off before snapshot create/revert.
- Create a fresh internal snapshot `pre-oneway-test` of the CURRENT state
  before any run; revert to it between scenarios.
- Never join the test VM to the real tailnet in the first pass:
  test with `-SkipTailscale -AllowedSource 192.168.122.1`.
  A later, separate pass may install Tailscale with `-SkipTailscaleLogin`,
  and only join for real with a single-use auth key + test hostname.

## Scenario A — admin full install (host-only/NAT equivalent)

In guest (Admin PowerShell, script copied in via ISO/share or downloaded):

```powershell
.\install-windows.ps1 -SkipTailscale -AllowedSource 192.168.122.1 -SshUser test
```

From CachyOS host:

```sh
ssh -i ~/.ssh/id_ed25519_cachyos_to_devices -o StrictHostKeyChecking=accept-new test@192.168.122.131 hostname
# expect: tiny11-test
```

In guest (negative test):

```powershell
ssh -o BatchMode=yes patt@192.168.122.1 hostname
# expect: Permission denied (publickey) — guest has no CachyOS key, host password auth is off
```

Also verify in guest: sshd service Automatic, firewall rule
`CachyOSOneWaySSH22` RemoteAddress = 192.168.122.1 only, default
`OpenSSH-Server-In-TCP` disabled, result at
`C:\ProgramData\CachyOS-OneWaySSH\result.json`. Reboot guest, repeat SSH test.
Run installer a second time (idempotent), then `-Uninstall` and re-test.

## Scenario B — standard user / no elevation

Revert snapshot. As a standard user (or with `-NoElevate`):

```powershell
.\install-windows.ps1 -NoElevate
# expect: exit 2, plain "administrator required" message, no changes
.\install-windows.ps1 -DryRun
# expect: plan + capability states printed, no changes
```

## Scenario C — ExecutionPolicy simulation

```powershell
Set-ExecutionPolicy Restricted -Scope CurrentUser
.\install-windows.ps1          # expect a clear policy message
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -DryRun
# expect: dry run proceeds
```

Revert to `pre-oneway-test`, shut the VM down, remove any temporary
host firewall openings used for file transfer.
