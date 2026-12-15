<#
.SYNOPSIS
    One-way SSH bootstrap for Windows targets: CachyOS -> this PC only.

.DESCRIPTION
    Installs/configures OpenSSH Server (key-only, single user), locks the
    firewall to the CachyOS source address, optionally installs Tailscale
    and joins the tailnet, and installs the CachyOS public key so only
    CachyOS (holder of the matching private key) can SSH in. This PC gets
    no credential for CachyOS, so it cannot SSH back.

.EXAMPLE
    # From an (optionally non-admin) PowerShell in the cloned repo:
    .\install-windows.ps1

.EXAMPLE
    # VM / LAN test without Tailscale:
    .\install-windows.ps1 -SkipTailscale -AllowedSource 192.168.122.1

.NOTES
    No private keys and no Tailscale auth keys are stored in this repo.
    The CachyOS private key stays on CachyOS (~/.ssh/id_ed25519_cachyos_to_devices).
#>
param(
    [string]$DeviceName = '',
    [string]$SshUser = $env:USERNAME,
    [string]$AllowedSource = '',
    [string]$TailscaleAuthKey = '',
    [string]$PortableZipUrl = '',
    [string]$PortableZipPath = '',
    [switch]$SkipTailscale,
    [switch]$SkipTailscaleLogin,
    [switch]$NoElevate,
    [switch]$DryRun,
    [switch]$Uninstall,
    [switch]$RemoveTailscaleOnUninstall,
    [switch]$DisableSshdOnUninstall
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'  # IWR progress bars spam the console host
# CachyOS -> devices public key (private key lives only on CachyOS).
$CachyosPublicKey = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPdI0fH+VO797tDyQtLXgFdFtheeWvQ+0CUmwJtaoTWh cachyos-to-devices'
$CachyosExpectedFingerprint = 'SHA256:MLtdcGPDSCrs2+arMM2lI7k8faQtoDwpQUgozHxx6w8'
$RuleName = 'CachyOSOneWaySSH22'
$DefaultRuleName = 'OpenSSH-Server-In-TCP'
$ManagedBegin = '# BEGIN cachyos-oneway-ssh inbound'
$ManagedEnd = '# END cachyos-oneway-ssh inbound'
$StateDir = Join-Path $env:ProgramData 'CachyOS-OneWaySSH'
$LogFile = Join-Path $StateDir 'install.log'
$script:Step = 0

function Write-Step([string]$Text) {
    $script:Step++
    Write-Host ("[{0}] {1}" -f $script:Step, $Text) -ForegroundColor Cyan
}

function Write-Ok([string]$Text) { Write-Host "  OK: $Text" -ForegroundColor Green }
function Write-Warn2([string]$Text) { Write-Host "  WARN: $Text" -ForegroundColor Yellow }

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-DeviceName([string]$Value) {
    $normalized = ($Value.Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '-').Trim('-')
    if ($normalized -notmatch '^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$') {
        throw "Device name '$Value' is not DNS-safe. Use letters, numbers, hyphens (max 32 chars)."
    }
    if ($normalized -eq 'cachyos') { throw 'Device name must not be cachyos (that is the source machine).' }
    return $normalized
}

function Start-ElevatedSelf([string]$ArgumentString) {
    if (-not $PSCommandPath) {
        throw 'Cannot self-elevate a piped (irm | iex) script. Save install-windows.ps1 to a file first, then run it.'
    }
    Write-Host 'Requesting administrator approval (UAC)...' -ForegroundColor Yellow
    Write-Host "Elevating: powershell.exe $ArgumentString"
    $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $ArgumentString -Wait -PassThru
    exit $proc.ExitCode
}

function Get-TailscaleSourceIp([string]$TailscalePath) {
    if (-not (Test-Path $TailscalePath)) { return '' }
    try {
        $status = & $TailscalePath status --json 2>$null | ConvertFrom-Json
        $peers = @($status.Peer.PSObject.Properties.Value)
        foreach ($peer in $peers) {
            if ($peer.HostName -eq 'cachyos' -or $peer.DNSName -like 'cachyos.*') {
                return [string]$peer.TailscaleIPs[0]
            }
        }
    } catch { }
    return ''
}

function Install-Tailscale([string]$TailscalePath) {
    if (Test-Path $TailscalePath) { return $false }
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($winget) {
        & $winget.Source install --id Tailscale.Tailscale --exact --silent --accept-source-agreements --accept-package-agreements | Out-Null
        if ($LASTEXITCODE -eq 0 -and (Test-Path $TailscalePath)) { return $true }
        Write-Warn2 'winget could not finish Tailscale install; falling back to the official installer.'
    }
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $packagePage = (Invoke-WebRequest -UseBasicParsing -Uri 'https://pkgs.tailscale.com/stable/').Content
    $installerName = [regex]::Match($packagePage, 'tailscale-setup-[0-9.]+\.exe').Value
    if (-not $installerName) { throw 'Could not find the current Tailscale Windows installer.' }
    $tempDir = Join-Path $env:TEMP ('cachyos-oneway-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    try {
        $installerPath = Join-Path $tempDir $installerName
        $checksumPath = "$installerPath.sha256"
        Invoke-WebRequest -UseBasicParsing -Uri "https://pkgs.tailscale.com/stable/$installerName" -OutFile $installerPath
        Invoke-WebRequest -UseBasicParsing -Uri "https://pkgs.tailscale.com/stable/$installerName.sha256" -OutFile $checksumPath
        $expected = ((Get-Content -LiteralPath $checksumPath -Raw) -split '\s+')[0].ToLowerInvariant()
        $actual = (Get-FileHash -LiteralPath $installerPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) { throw 'Tailscale installer checksum verification failed.' }
        $proc = Start-Process -FilePath $installerPath -ArgumentList '/quiet /norestart' -Wait -PassThru
        if ($proc.ExitCode -ne 0) { throw "Tailscale installer exited with code $($proc.ExitCode)." }
    } finally {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $TailscalePath)) { throw 'Tailscale installation finished, but tailscale.exe was not found.' }
    return $true
}

function Invoke-TailscaleUp([string]$TailscalePath, [string]$Name, [string]$AuthKey) {
    $status = & $TailscalePath status 2>&1
    $loggedIn = ($LASTEXITCODE -eq 0 -and ($status -join "`n") -notmatch 'Logged out')
    if ($AuthKey) {
        # Never print this command (contains the auth key).
        & $TailscalePath up "--hostname=$Name" --accept-routes=false --accept-dns=false "--authkey=$AuthKey" 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'tailscale up with auth key failed.' }
        return
    }
    if ($loggedIn) {
        & $TailscalePath set "--hostname=$Name" --accept-routes=false --accept-dns=false 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0) { & $TailscalePath up "--hostname=$Name" --accept-routes=false --accept-dns=false 2>&1 | Out-Null }
        return
    }
    Write-Host '  Opening Tailscale sign-in in your browser (one-time)...' -ForegroundColor Yellow
    $output = & $TailscalePath up "--hostname=$Name" --accept-routes=false --accept-dns=false 2>&1
    $output | ForEach-Object { Write-Host "  $_" }
    $url = [regex]::Match(($output -join "`n"), 'https://login\.tailscale\.com/a/[A-Za-z0-9]+').Value
    if ($url) { Start-Process $url }
    for ($i = 0; $i -lt 60; $i++) {
        Start-Sleep -Seconds 2
        $s = & $TailscalePath status 2>&1
        if ($LASTEXITCODE -eq 0 -and ($s -join "`n") -notmatch 'Logged out') { return }
    }
    throw 'Tailscale is not connected. Finish sign-in in the browser, then rerun this installer.'
}

function Get-AuthorizedKeysPath([string]$User) {
    $acct = Get-LocalUser -Name $User -ErrorAction Stop
    $isAdmin = $false
    try { $isAdmin = (@(Get-LocalGroupMember -Group Administrators -ErrorAction Stop | ForEach-Object Name) -contains "$env:COMPUTERNAME\$User") } catch { }
    if ($isAdmin) {
        return @{ Mode = 'admin'; Path = (Join-Path $env:ProgramData 'ssh\administrators_authorized_keys') }
    }
    $profilePath = $acct | Select-Object -ExpandProperty SID | ForEach-Object {
        (New-Object Security.Principal.SecurityIdentifier($_.Value)).Translate([Security.Principal.NTAccount]).Value
    }
    $homeDir = Join-Path $env:SystemDrive "Users\$User"
    if (-not (Test-Path $homeDir)) { $homeDir = $env:USERPROFILE }
    return @{ Mode = 'user'; Path = (Join-Path $homeDir '.ssh\authorized_keys') }
}

function Install-PortableOpenSsh {
    # Fallback when the OpenSSH Server capability payload is unavailable
    # (e.g. Tiny11/stripped images, Windows Update disabled): download the
    # official Win32-OpenSSH zip from GitHub and install its sshd service.
    $zipSource = if ($PortableZipPath) { "local path $PortableZipPath" } elseif ($PortableZipUrl) { "url $PortableZipUrl" } else { 'GitHub latest release' }
    Write-Warn2 "Capability method unavailable; using portable Win32-OpenSSH fallback (source: $zipSource)."
    $tmp = Join-Path $env:TEMP ('Win32OpenSSH-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    try {
        $zip = Join-Path $tmp 'OpenSSH-Win64.zip'
        if ($PortableZipPath -and (Test-Path $PortableZipPath)) {
            Copy-Item -LiteralPath $PortableZipPath -Destination $zip -Force
        } elseif ($PortableZipUrl) {
            Invoke-WebRequest -UseBasicParsing -Uri $PortableZipUrl -OutFile $zip
        } else {
            # Pinned known-good production build (the repo's "latest" is a
            # newer Preview whose service model fails on some images).
            $pinnedUrl = 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/v9.8.3.0p2-Preview/OpenSSH-Win64.zip'
            Invoke-WebRequest -UseBasicParsing -Uri $pinnedUrl -OutFile $zip
        }
        $stage = Join-Path $tmp 'extract'
        Expand-Archive -LiteralPath $zip -DestinationPath $stage -Force
        $installScript = Get-ChildItem -LiteralPath $stage -Recurse -Filter 'install-sshd.ps1' | Select-Object -First 1
        if (-not $installScript) { throw 'install-sshd.ps1 not found inside OpenSSH-Win64.zip.' }
        $srcDir = $installScript.Directory.FullName
        $destDir = Join-Path $env:ProgramFiles 'OpenSSH'
        if (Test-Path $destDir) { Remove-Item -LiteralPath $destDir -Recurse -Force }
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
        Copy-Item -Path (Join-Path $srcDir '*') -Destination $destDir -Recurse -Force
        # Win32-OpenSSH (portable) expects its config + host keys under
        # %ProgramData%\ssh\, and the zip ships only sshd_config_default.
        $progDataSshDir = Join-Path $env:ProgramData 'ssh'
        New-Item -ItemType Directory -Path $progDataSshDir -Force | Out-Null
        $destConfig = Join-Path $progDataSshDir 'sshd_config'
        if (-not (Test-Path $destConfig)) { Copy-Item -LiteralPath (Join-Path $destDir 'sshd_config_default') -Destination $destConfig -Force }
        # Invoke in-process: a child powershell.exe -File with a space in
        # "C:\Program Files\..." breaks native argument quoting on PS 5.1.
        & (Join-Path $destDir 'install-sshd.ps1')
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
    return @{ Dir = $destDir; Config = $destConfig }
}

try {
    if (-not $DeviceName) { $DeviceName = Assert-DeviceName $env:COMPUTERNAME } else { $DeviceName = Assert-DeviceName $DeviceName }
    $isAdmin = Test-IsAdministrator
    New-Item -ItemType Directory -Path $StateDir -Force -ErrorAction SilentlyContinue | Out-Null
    Start-Transcript -Path $LogFile -Append | Out-Null

    Write-Step "Preflight: device=$DeviceName user=$SshUser admin=$isAdmin zipUrlSet=$([bool]$PortableZipUrl) zipPathSet=$([bool]$PortableZipPath)"

    if ($DryRun) {
        Write-Host 'DRY RUN - no changes will be made.' -ForegroundColor Yellow
        Write-Host "  Plan: install OpenSSH Server (capability), key-only sshd for user $SshUser, firewall TCP/22 from <AllowedSource>, CachyOS key fingerprint $CachyosExpectedFingerprint"
        if ($SkipTailscale) { Write-Host '  Tailscale: skipped' } else { Write-Host "  Tailscale: install if missing, then join as hostname=$DeviceName" }
        foreach ($cap in @('OpenSSH.Client~~~~0.0.1.0', 'OpenSSH.Server~~~~0.0.1.0')) {
            try { $st = (Get-WindowsCapability -Online -Name $cap -ErrorAction Stop).State; Write-Host "  Capability $cap : $st" } catch { Write-Host "  Capability $cap : query failed ($($_.Exception.Message))" }
        }
        Write-Host (Get-ExecutionPolicy -List | Out-String)
        Write-Ok 'Dry run complete.'
        Stop-Transcript | Out-Null
        exit 0
    }

    if (-not $isAdmin) {
        if ($NoElevate) {
            Write-Warn2 'Not running as Administrator and -NoElevate was given. Full install needs elevation.'
            Write-Host '  This PC can do per-user work, but Tailscale/OpenSSH Server/firewall are machine-wide and require admin.'
            Stop-Transcript | Out-Null
            exit 2
        }
        # Build elevation args explicitly from the named variables at script
        # scope. (Deriving them from $PSBoundParameters inside a helper
        # function silently yields nothing on PS 5.1.)
        $elevTokens = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
        if ($SkipTailscale) { $elevTokens += '-SkipTailscale' }
        if ($SkipTailscaleLogin) { $elevTokens += '-SkipTailscaleLogin' }
        if ($NoElevate) { $elevTokens += '-NoElevate' }
        if ($DryRun) { $elevTokens += '-DryRun' }
        if ($Uninstall) { $elevTokens += '-Uninstall' }
        if ($RemoveTailscaleOnUninstall) { $elevTokens += '-RemoveTailscaleOnUninstall' }
        if ($DisableSshdOnUninstall) { $elevTokens += '-DisableSshdOnUninstall' }
        $elevTokens += '-DeviceName'; $elevTokens += "`"$DeviceName`""
        $elevTokens += '-SshUser'; $elevTokens += "`"$SshUser`""
        if ($AllowedSource) { $elevTokens += '-AllowedSource'; $elevTokens += "`"$AllowedSource`"" }
        if ($PortableZipUrl) { $elevTokens += '-PortableZipUrl'; $elevTokens += "`"$PortableZipUrl`"" }
        if ($PortableZipPath) { $elevTokens += '-PortableZipPath'; $elevTokens += "`"$PortableZipPath`"" }
        # TailscaleAuthKey is deliberately NOT forwarded; the elevated
        # process prompts for it privately if needed.
        Stop-Transcript | Out-Null
        Start-ElevatedSelf -ArgumentString ($elevTokens -join ' ')
    }

    # Re-resolve inside elevated session.
    $OpenSshDir = Join-Path $env:WINDIR 'System32\OpenSSH'
    $sshdExe = Join-Path $OpenSshDir 'sshd.exe'
    $sshKeygen = Join-Path $OpenSshDir 'ssh-keygen.exe'
    $sshdConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
    $tailscaleExe = Join-Path $env:ProgramFiles 'Tailscale IPN\tailscale.exe'

    if ($Uninstall) {
        # Portable installs keep sshd_config next to sshd.exe instead of
        # under ProgramData\ssh; resolve whichever exists.
        foreach ($cand in @((Join-Path $env:ProgramData 'ssh\sshd_config'), (Join-Path $env:ProgramFiles 'OpenSSH\sshd_config'))) {
            if (Test-Path $cand) { $sshdConfig = $cand; break }
        }
        foreach ($candDir in @((Join-Path $env:WINDIR 'System32\OpenSSH'), (Join-Path $env:ProgramFiles 'OpenSSH'))) {
            $candExe = Join-Path $candDir 'sshd.exe'
            if (Test-Path $candExe) { $sshdExe = $candExe; break }
        }
        Write-Step 'Uninstall: firewall rule'
        Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
        Write-Step 'Uninstall: restore default OpenSSH firewall rule'
        $def = Get-NetFirewallRule -Name $DefaultRuleName -ErrorAction SilentlyContinue
        if ($def) { $def | Disable-NetFirewallRule | Out-Null }
        Write-Step 'Uninstall: sshd_config managed block + CachyOS key'
        if (Test-Path $sshdConfig) {
            $text = [IO.File]::ReadAllText($sshdConfig)
            $pattern = '(?ms)^' + [regex]::Escape($ManagedBegin) + '\r?\n.*?^' + [regex]::Escape($ManagedEnd) + '\r?\n?'
            $text = [regex]::Replace($text, $pattern, '')
            [IO.File]::WriteAllText($sshdConfig, $text, [Text.UTF8Encoding]::new($false))
        }
        try {
            $ak = Get-AuthorizedKeysPath -User $SshUser
            if (Test-Path $ak.Path) {
                $lines = Get-Content -LiteralPath $ak.Path | Where-Object { $_ -ne $CachyosPublicKey }
                [IO.File]::WriteAllLines($ak.Path, [string[]]$lines, [Text.UTF8Encoding]::new($false))
            }
        } catch { Write-Warn2 "Could not clean authorized_keys: $($_.Exception.Message)" }
        if (Test-Path $sshdExe) {
            & $sshdExe -t 2>$null
            if ($LASTEXITCODE -eq 0) { Restart-Service -Name sshd -ErrorAction SilentlyContinue }
        }
        if ($DisableSshdOnUninstall) {
            Stop-Service -Name sshd -ErrorAction SilentlyContinue
            Set-Service -Name sshd -StartupType Disabled -ErrorAction SilentlyContinue
        }
        if ($RemoveTailscaleOnUninstall -and (Test-Path $tailscaleExe)) {
            & $tailscaleExe down 2>&1 | Out-Null
        }
        Write-Ok 'Uninstall complete. (OpenSSH/Tailscale binaries were left installed unless the -Remove* switches were used.)'
        Stop-Transcript | Out-Null
        exit 0
    }

    # ---------------- Full install ----------------
    # Order: existing capability install -> portable Win32-OpenSSH (fast,
    # no Windows Update dependency; required on stripped images such as
    # Tiny11 where the FoD payload is missing) -> capability as last resort.
    Write-Step 'OpenSSH Server'
    $capSshd = Join-Path $env:WINDIR 'System32\OpenSSH\sshd.exe'
    $capConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
    $capKeygen = Join-Path $env:WINDIR 'System32\OpenSSH\ssh-keygen.exe'
    $portSshd = Join-Path $env:ProgramFiles 'OpenSSH\sshd.exe'
    $portConfig = Join-Path $env:ProgramData 'ssh\sshd_config'
    $portKeygen = Join-Path $env:ProgramFiles 'OpenSSH\ssh-keygen.exe'
    if ((Test-Path $capSshd) -and (Test-Path $capConfig) -and (Test-Path $capKeygen)) {
        $OpenSshDir = Join-Path $env:WINDIR 'System32\OpenSSH'
        $sshdExe = $capSshd
        $sshKeygen = $capKeygen
        $sshdConfig = $capConfig
        Write-Ok 'Using existing capability OpenSSH (System32\OpenSSH)'
    } elseif ((Test-Path $portSshd) -and (Test-Path $portConfig) -and (Test-Path $portKeygen)) {
        $OpenSshDir = Join-Path $env:ProgramFiles 'OpenSSH'
        $sshdExe = $portSshd
        $sshKeygen = $portKeygen
        $sshdConfig = $portConfig
        Write-Ok 'Using existing portable OpenSSH (Program Files\OpenSSH)'
    } else {
        $portableError = $null
        try {
            $portable = Install-PortableOpenSsh
            $OpenSshDir = $portable.Dir
            $sshdExe = Join-Path $OpenSshDir 'sshd.exe'
            $sshKeygen = Join-Path $OpenSshDir 'ssh-keygen.exe'
            $sshdConfig = $portable.Config
            if (-not (Test-Path $sshdExe) -or -not (Test-Path $sshdConfig) -or -not (Test-Path $sshKeygen)) {
                throw 'Portable OpenSSH install did not produce sshd.exe/sshd_config/ssh-keygen.exe.'
            }
            Write-Ok "Using portable OpenSSH ($OpenSshDir)"
        } catch {
            $portableError = $_.Exception.Message
            Write-Warn2 "Portable OpenSSH failed ($portableError); trying Windows capability as last resort."
            $capName = 'OpenSSH.Server~~~~0.0.1.0'
            $state = Get-WindowsCapability -Online -Name $capName
            if ($state.State -ne 'Installed') { Add-WindowsCapability -Online -Name $capName | Out-Null }
            if (-not (Test-Path $capSshd) -or -not (Test-Path $capConfig)) {
                throw "OpenSSH Server unavailable. Portable error: $portableError"
            }
            $OpenSshDir = Join-Path $env:WINDIR 'System32\OpenSSH'
            $sshdExe = $capSshd
            $sshKeygen = $capKeygen
            $sshdConfig = $capConfig
            Write-Ok 'Using capability OpenSSH (System32\OpenSSH)'
        }
    }

    $tailscaleIp = ''
    if (-not $SkipTailscale) {
        Write-Step 'Tailscale'
        if (Install-Tailscale $tailscaleExe) { Write-Ok 'Tailscale installed' } else { Write-Ok 'Tailscale already present' }
        $authKey = $TailscaleAuthKey
        if (-not $authKey -and $env:TS_AUTHKEY) { $authKey = $env:TS_AUTHKEY }
        if (-not $authKey -and -not $SkipTailscaleLogin) {
            $secure = Read-Host 'Tailscale auth key (leave empty for browser sign-in)' -AsSecureString
            if ($secure.Length -gt 0) {
                $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
                try { $authKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            }
        }
        if (-not $SkipTailscaleLogin) {
            Invoke-TailscaleUp $tailscaleExe $DeviceName $authKey
        } else {
            Write-Warn2 'SkipTailscaleLogin: Tailscale installed but not joined.'
        }
        $authKey = ''  # drop secret reference
        try {
            $tailscaleIp = (& $tailscaleExe ip -4 2>$null | Select-Object -First 1).Trim()
            if ($tailscaleIp -match '^100\.') { Write-Ok "Tailscale IP $tailscaleIp" } else { $tailscaleIp = '' }
        } catch { }
    } else {
        Write-Step 'Tailscale skipped (-SkipTailscale)'
    }

    if (-not $AllowedSource) {
        if (Test-Path $tailscaleExe) { $AllowedSource = Get-TailscaleSourceIp $tailscaleExe }
    }
    if (-not $AllowedSource) {
        $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
        if ($route) {
            $AllowedSource = $route.NextHop
            Write-Warn2 "No Tailscale peer 'cachyos' found; using default gateway $AllowedSource as allowed source (LAN/VM test mode)."
        }
    }
    if ($AllowedSource -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { throw 'AllowedSource is empty or invalid. Pass -AllowedSource <CachyOS IP> (e.g. its Tailscale 100.x address).' }

    Write-Step 'Host keys (before config validation)'
    & $sshKeygen -A | Out-Null

    Write-Step 'sshd_config (key-only, single user)'
    $configText = [IO.File]::ReadAllText($sshdConfig)
    $backup = "$sshdConfig.cachyos-oneway.bak"
    if (-not (Test-Path $backup)) { Copy-Item -LiteralPath $sshdConfig -Destination $backup -Force }
    $pattern = '(?ms)^' + [regex]::Escape($ManagedBegin) + '\r?\n.*?^' + [regex]::Escape($ManagedEnd) + '\r?\n?'
    $stripped = [regex]::Replace($configText, $pattern, '')
    $managed = @(
        $ManagedBegin,
        'PubkeyAuthentication yes',
        'PasswordAuthentication no',
        'KbdInteractiveAuthentication no',
        'PermitRootLogin no',
        "AllowUsers $SshUser",
        $ManagedEnd,
        ''
    ) -join "`r`n"
    [IO.File]::WriteAllText($sshdConfig, $managed + $stripped.TrimStart(), [Text.UTF8Encoding]::new($false))
    & $sshdExe -t
    if ($LASTEXITCODE -ne 0) {
        Copy-Item -LiteralPath $backup -Destination $sshdConfig -Force
        throw 'sshd rejected the new config; original configuration restored.'
    }
    $effective = & $sshdExe -T 2>&1
    if (@($effective) -notcontains 'passwordauthentication no' -or @($effective) -notcontains 'pubkeyauthentication yes') {
        Copy-Item -LiteralPath $backup -Destination $sshdConfig -Force
        throw 'sshd is not using key-only settings; original configuration restored.'
    }
    Write-Ok 'Key-only sshd config validated'

    Write-Step 'CachyOS public key (authorized_keys)'
    $akInfo = Get-AuthorizedKeysPath -User $SshUser
    $akDir = Split-Path -Parent $akInfo.Path
    New-Item -ItemType Directory -Path $akDir -Force | Out-Null
    if (-not (Test-Path $akInfo.Path)) { New-Item -ItemType File -Path $akInfo.Path -Force | Out-Null }
    if (-not (Select-String -LiteralPath $akInfo.Path -SimpleMatch $CachyosPublicKey -Quiet -ErrorAction SilentlyContinue)) {
        Add-Content -LiteralPath $akInfo.Path -Value $CachyosPublicKey -Encoding ascii
    }
    if ($akInfo.Mode -eq 'admin') {
        & icacls.exe $akInfo.Path /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
    } else {
        $acct = "$env:COMPUTERNAME\$SshUser"
        & icacls.exe $akInfo.Path /inheritance:r /grant:r "${acct}:F" '*S-1-5-18:F' | Out-Null
    }
    if ($LASTEXITCODE -ne 0) { throw 'Could not lock down authorized_keys ACL.' }
    Write-Ok "$($akInfo.Mode) authorized_keys: $($akInfo.Path)"

    Write-Step 'Host keys + sshd service'
    & $sshKeygen -A | Out-Null
    # Some stripped images lack the machine ProgramData variable, which
    # service-mode sshd needs to expand its default config/host-key paths.
    if (-not [Environment]::GetEnvironmentVariable('ProgramData', 'Machine')) {
        [Environment]::SetEnvironmentVariable('ProgramData', "$env:SystemDrive\ProgramData", 'Machine')
        Write-Warn2 'Set missing machine ProgramData variable; a reboot may be needed for SCM to pick it up.'
    }
    Set-Service -Name sshd -StartupType Automatic
    $serviceOk = $true
    try {
        $svc = Get-Service -Name sshd
        if ($svc.Status -ne 'Running') { Start-Service -Name sshd }
        else { Restart-Service -Name sshd }
        (Get-Service -Name sshd).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
        Write-Ok 'sshd running (Automatic)'
    } catch {
        # Do not abort here: firewall + summary below still complete the
        # configuration. (Observed on Tiny11: sshd runs fine in the
        # foreground but its service exits 1067 in Session 0.)
        $serviceOk = $false
        Write-Warn2 "sshd service failed to start: $($_.Exception.Message)"
        Write-Warn2 "Continuing; check 'Get-WinEvent -LogName OpenSSH/Operational' in the guest."
    }

    Write-Step 'Firewall: TCP/22 only from CachyOS source'
    Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
    New-NetFirewallRule -Name $RuleName -DisplayName 'CachyOS OneWay SSH (source locked)' -Enabled True -Direction Inbound -Protocol TCP -LocalPort 22 -RemoteAddress $AllowedSource -Profile Any -Action Allow | Out-Null
    $defRule = Get-NetFirewallRule -Name $DefaultRuleName -ErrorAction SilentlyContinue
    if ($defRule) {
        $defRule | Disable-NetFirewallRule | Out-Null
        Write-Warn2 "Disabled broad default rule $DefaultRuleName (only the source-locked rule is enabled)."
    }
    Write-Ok "Allowed source: $AllowedSource"

    Write-Step 'Result summary'
    $result = [ordered]@{
        deviceName = $DeviceName; sshUser = $SshUser; allowedSource = $AllowedSource
        tailscaleIp = $tailscaleIp; cachyosKeyFingerprint = $CachyosExpectedFingerprint
        openSshDir = $OpenSshDir; sshdConfig = $sshdConfig; sshdServiceRunning = $serviceOk
        host = $env:COMPUTERNAME; time = (Get-Date -Format o)
    }
    ($result | ConvertTo-Json) | Set-Content -LiteralPath (Join-Path $StateDir 'result.json') -Encoding UTF8
    Write-Host ''
    if (-not $serviceOk) {
        Write-Host 'INCOMPLETE: configuration and firewall are in place, but the sshd service did not start.' -ForegroundColor Yellow
        Write-Host '  Try restarting the service later (Start-Service sshd) or reboot, then check the OpenSSH Operational log.'
        Stop-Transcript | Out-Null
        exit 1
    }
    Write-Host "DONE. From CachyOS run:  ssh -i ~/.ssh/id_ed25519_cachyos_to_devices $SshUser@$DeviceName" -ForegroundColor Green
    if ($tailscaleIp) { Write-Host "     (or explicitly: ssh -i ~/.ssh/id_ed25519_cachyos_to_devices ${SshUser}@${tailscaleIp})" -ForegroundColor Green }
    Write-Host '     Reverse direction (this PC -> CachyOS) has no key here and password auth is off on CachyOS: it must fail.'
    Stop-Transcript | Out-Null
    exit 0
} catch {
    Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
    try { Stop-Transcript | Out-Null } catch { }
    exit 1
}
