# Installs rdp-pubkey on this machine, by hand (WFVM does it declaratively: `rdp-pubkey.enable`): the
# subauthentication DLL for LSASS, the credential provider and filter for LogonUI, the data
# directory with each user's authorized keys, and RDP without Network Level Authentication.
#
#   install.ps1 -Bin <dir with rdppk-*.dll> [-User <name> -Keys <authorized_keys file>]...
#
# LSA protection (RunAsPPL) must be off: LSASS then loads only Microsoft-signed plug-ins.
param(
  [Parameter(Mandatory)] [string] $Bin,
  [string] $User,
  [string] $Keys
)
$ErrorActionPreference = 'Stop'

$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$ppl = (Get-ItemProperty $lsa -Name RunAsPPL -ErrorAction SilentlyContinue).RunAsPPL
if ($ppl) {
  Write-Warning "RunAsPPL is ${ppl}: setting it to 0; LSASS loads the DLL only after a reboot"
  Set-ItemProperty $lsa -Name RunAsPPL -Value 0 -Type DWord
}

# the security package: LSASS loads the ones listed in Security Packages, by DLL name from
# System32, at boot. A new version of an already-loaded DLL needs a reboot
Copy-Item "$Bin\rdppk-ap.dll" "$env:SystemRoot\System32\rdppk-ap.dll" -Force -ErrorAction Continue
$pkgs = @((Get-ItemProperty $lsa).'Security Packages' | Where-Object { $_ -and $_ -ne 'rdppk-ap' })
Set-ItemProperty $lsa -Name 'Security Packages' -Type MultiString -Value ($pkgs + 'rdppk-ap')

# the data directory: administrators and SYSTEM only (ProgramData lets Users create files)
$data = "$env:ProgramData\rdp-pubkey"
New-Item "$data\authorized_keys" -ItemType Directory -Force | Out-Null
icacls $data /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
if ($User) { Copy-Item $Keys "$data\authorized_keys\$User" -Force }

# the credential provider and its filter, one DLL
$cp = "$env:SystemRoot\System32\rdppk-cp.dll"
Copy-Item "$Bin\rdppk-cp.dll" $cp -Force -ErrorAction Continue
$auth = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication'
foreach ($c in @(
    @{ Id = '{26a0083d-045e-4b56-88b5-cf7300ce35af}'; Name = 'rdp-pubkey'; Key = 'Credential Providers' },
    @{ Id = '{0726893a-6567-4ded-8201-0ad454309f0c}'; Name = 'rdp-pubkey filter'; Key = 'Credential Provider Filters' })) {
  New-Item "$auth\$($c.Key)\$($c.Id)" -Force | Set-ItemProperty -Name '(default)' -Value $c.Name
  $clsid = "Registry::HKEY_CLASSES_ROOT\CLSID\$($c.Id)"
  New-Item $clsid -Force | Set-ItemProperty -Name '(default)' -Value $c.Name
  New-Item "$clsid\InprocServer32" -Force | Out-Null
  Set-ItemProperty "$clsid\InprocServer32" -Name '(default)' -Value $cp
  Set-ItemProperty "$clsid\InprocServer32" -Name ThreadingModel -Value Apartment
}

# RDP: no NLA, so the client's credentials reach LogonUI; never prompting for a password, so
# they are used. The port should be reachable only through an SSH tunnel
$rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
Set-ItemProperty $rdp -Name UserAuthentication -Value 0 -Type DWord
Set-ItemProperty $rdp -Name fPromptForPassword -Value 0 -Type DWord
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0 -Type DWord
