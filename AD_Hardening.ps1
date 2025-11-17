<# ======================================================================
 Active Directory Hardening Script
- Team Bravo - CSEC473 Fall 2025
====================================================================== #>

# ---------------- CONFIGURATIONS ----------------
Import-Module ActiveDirectory -ErrorAction Stop
Import-Module DnsServer -ErrorAction SilentlyContinue

$DomainName        = (Get-ADDomain).DNSRoot
$DnsZoneName       = $DomainName                 # AD-integrated forward zone
$ExportDir         = "C:\BlueTeam\Baseline"      # local baseline export path
$EmergencySam      = "edward.nashton"

# Domain password policy
$MinLength         = 15
$MaxAgeDays        = 90
$HistoryCount      = 5
$ComplexityEnabled = $true

# Account lockout
$LockoutThreshold  = 3
$LockoutDurationMin = 15
$LockoutResetMin    = 15

# Windows Firewall (Domain): allow only DC-relevant inbound ports
# DNS(53), LDAP(389), LDAPS(636 if used), Kerberos(88,464), SMB(445), RDP(3389), RPC(135) + AD DS RPC range (dynamic)
$AllowTcpPorts = @(53,88,135,389,445,464,3389,636)
$AllowUdpPorts = @(53,88,389,464)

# ---------------- PREP ----------------
New-Item -ItemType Directory -Force -Path $ExportDir | Out-Null
Write-Host "[*] Hardening Domain: $DomainName"

# ---------------- 1) DOMAIN PASSWORD & LOCKOUT POLICY ----------------
Write-Host "[*] Applying domain password/lockout policy..."
Set-ADDefaultDomainPasswordPolicy `
  -ComplexityEnabled:$ComplexityEnabled `
  -MinPasswordLength $MinLength `
  -MaxPasswordAge (New-TimeSpan -Days $MaxAgeDays) `
  -PasswordHistoryCount $HistoryCount `
  -LockoutThreshold $LockoutThreshold `
  -LockoutDuration (New-TimeSpan -Minutes $LockoutDurationMin) `
  -LockoutObservationWindow (New-TimeSpan -Minutes $LockoutResetMin)

# ---------------- 2) DISABLE GUEST ACCOUNT ----------------
Write-Host "[*] Disabling Guest account if present..."
try {
  $guest = Get-ADUser -Identity "Guest" -ErrorAction Stop
  Disable-ADAccount -Identity $guest -ErrorAction Stop
} catch { Write-Host "   [i] Guest not found or already disabled." }

# ---------------- 4) AUTH HARDENING: NTLM/LM & ANON ENUM ----------------
Write-Host "[*] Enforcing NTLMv2; disabling LM; restricting anonymous enumeration..."
# NTLM/LM
New-Item -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LmCompatibilityLevel" -Type DWord -Value 5  # NTLMv2 only
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "NoLMHash" -Type DWord -Value 1
# Anonymous enumeration restrictions
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -Type DWord -Value 1       # no anon enum SAM/shares
Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymousSAM" -Type DWord -Value 1    # no anon enum SAM accounts

# ---------------- 5) INTERACTIVE LOGON: CTRL+ALT+DEL ----------------
Write-Host "[*] Requiring Ctrl+Alt+Del at logon..."
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -Name "DisableCAD" -Type DWord -Value 0

# Restrict RDP sign-in right to Administrators only (SeRemoteInteractiveLogonRight)
Write-Host "[*] Restricting RDP logon right to Administrators..."
$inf = @"
[Unicode]
Unicode=yes
[Version]
signature=`"$CHICAGO$`"
Revision=1
[Privilege Rights]
SeRemoteInteractiveLogonRight = *S-1-5-32-544
"@
$infPath = Join-Path $env:TEMP "rdp_rights.inf"
$cfgSdb  = Join-Path $env:TEMP "rdp_rights.sdb"
$inf | Out-File -Encoding ASCII $infPath
secedit /configure /db $cfgSdb /cfg $infPath /quiet

# ---------------- 7) ADVANCED AUDIT POLICY ----------------
Write-Host "[*] Enabling advanced auditing (logon, account mgmt, DS access, process creation)..."
$cats = @(
  @{Name='Logon';                         Succ=$true; Fail=$true},
  @{Name='Account Lockout';               Succ=$true; Fail=$true},
  @{Name='Account Management';            Succ=$true; Fail=$true},
  @{Name='Credential Validation';         Succ=$true; Fail=$true},
  @{Name='Directory Service Changes';     Succ=$true; Fail=$true},
  @{Name='Directory Service Access';      Succ=$true; Fail=$true},
  @{Name='Policy Change';                 Succ=$true; Fail=$true},
  @{Name='Privilege Use';                 Succ=$false;Fail=$true},
  @{Name='Process Creation';              Succ=$true; Fail=$false},
  @{Name='Security Group Management';     Succ=$true; Fail=$true}
)
foreach ($c in $cats) {
  auditpol /set /subcategory:$($c.Name) /success:$(if($c.Succ){'enable'}else{'disable'}) /failure:$(if($c.Fail){'enable'}else{'disable'}) | Out-Null
}

# Include command line in 4688 events
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1

# ---------------- 8) POWERSHELL LOGGING ----------------
Write-Host "[*] Enabling PowerShell Module + Script Block logging..."
$psBase = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
New-Item -Path $psBase -Force | Out-Null
# Module logging
New-Item -Path "$psBase\ModuleLogging" -Force | Out-Null
Set-ItemProperty -Path "$psBase\ModuleLogging" -Name "EnableModuleLogging" -Type DWord -Value 1
New-Item -Path "$psBase\ModuleLogging\ModuleNames" -Force | Out-Null
New-ItemProperty -Path "$psBase\ModuleLogging\ModuleNames" -Name "*" -PropertyType String -Value "*" -Force | Out-Null
# Script Block logging
New-Item -Path "$psBase\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$psBase\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Type DWord -Value 1

# ---------------- 9) LDAP: DISABLE ANONYMOUS BINDS ----------------
Write-Host "[*] Disabling anonymous LDAP binds (dSHeuristics = 0000002)..."
$root = Get-ADRootDSE
$cfg  = [ADSI]("LDAP://{0}" -f $root.configurationNamingContext)
$dsSvc = ($cfg.Children | Where-Object { $_.distinguishedName -like "CN=Directory Service,*" })
if ($dsSvc.Properties["dSHeuristics"].Count -eq 0 -or $dsSvc.Properties["dSHeuristics"][0] -ne "0000002") {
  $dsSvc.Put("dSHeuristics","0000002")
  $dsSvc.SetInfo()
} else {
  Write-Host "   [i] dSHeuristics already set."
}

# ---------------- 10) DNS: SECURE DYNAMIC UPDATES & RESTRICT TRANSFERS ----------------
if (Get-Module DnsServer) {
  Write-Host "[*] Hardening DNS zone '$DnsZoneName' (secure updates; restricted transfers)..."
  try {
    Set-DnsServerPrimaryZone -Name $DnsZoneName -DynamicUpdate Secure -ErrorAction Stop
    # Only to NS-listed servers; notify NS only
    Set-DnsServerPrimaryZone -Name $DnsZoneName -SecureSecondaries ToNameServer -Notify Notify
  } catch {
    Write-Host "   [i] DNS zone update skipped/failed: $($_.Exception.Message)"
  }
} else {
  Write-Host "   [i] DnsServer module unavailable; skipping DNS hardening."
}

# ---------------- 11) BASELINE EXPORTS ----------------
Write-Host "[*] Exporting AD users/groups and DNS (if available) to $ExportDir ..."
Get-ADUser -Filter * -Properties SamAccountName,Enabled,WhenCreated,MemberOf |
  Select-Object Name,SamAccountName,Enabled,WhenCreated,MemberOf |
  Export-Csv -NoTypeInformation -Path (Join-Path $ExportDir "ADUsers.csv")

Get-ADGroup -Filter * -Properties GroupScope,GroupCategory,Members |
  Select-Object Name,SamAccountName,GroupScope,GroupCategory,Members |
  Export-Csv -NoTypeInformation -Path (Join-Path $ExportDir "ADGroups.csv")

if (Get-Module DnsServer) {
  try {
    Export-DnsServerZone -Name $DnsZoneName -FileName (Join-Path $ExportDir "DNS_${DnsZoneName}.txt") -ErrorAction Stop
  } catch {
    Write-Host "   [i] DNS export skipped/failed: $($_.Exception.Message)"
  }
}

# ---------------- 12) EMERGENCY ADMIN CREATION: edward.nashton ----------------
Write-Host "[*] Creating emergency admin account: $EmergencySam"

$securePwd = ConvertTo-SecureString "P,9[fI!kBq<vbWQc" -AsPlainText -Force
$ou = (Get-ADDomain).UsersContainer

if (Get-ADUser -Filter "SamAccountName -eq '$EmergencySam'" -ErrorAction SilentlyContinue) {
    Write-Host "[i] User $EmergencySam already exists. Resetting password and enabling account."
    Set-ADAccountPassword -Identity $EmergencySam -Reset -NewPassword $securePwd -ErrorAction Stop
    Unlock-ADAccount -Identity $EmergencySam -ErrorAction SilentlyContinue
    Enable-ADAccount -Identity $EmergencySam -ErrorAction SilentlyContinue
} else {
    Write-Host "[*] Creating user $EmergencySam ..."
    New-ADUser `
        -SamAccountName $EmergencySam `
        -Name $EmergencyDisplayName `
        -GivenName ($EmergencyDisplayName.Split(' ')[0]) `
        -Surname ($EmergencyDisplayName.Split(' ')[-1]) `
        -DisplayName $EmergencyDisplayName `
        -AccountPassword $securePwd `
        -Enabled $true `
        -Path $ou `
        -PasswordNeverExpires $false `
        -ChangePasswordAtLogon $false
    Write-Host "[+] Created $EmergencySam"
}

# add to Domain Admins if requested
if ($AddEmergencyToDomainAdmins) {
  try {
    Add-ADGroupMember -Identity "Domain Admins" -Members $EmergencySam -ErrorAction Stop
    Write-Host "[+] Added $EmergencySam to Domain Admins"
  } catch {
    Write-Host "[!] Failed to add $EmergencySam to Domain Admins: $($_.Exception.Message)"
  }
}

# set account expiration for safety
try {
  $expiry = (Get-Date).AddHours($EmergencyExpireHours)
  Set-ADUser -Identity $EmergencySam -AccountExpirationDate $expiry
  Write-Host "[*] Set account expiration: $expiry (UTC: $($expiry.ToUniversalTime()))"
} catch {
  Write-Host "   [!] Failed to set expiration: $($_.Exception.Message)"
}

# print password once to console (copy to secure offline store). Clear variable later.
Write-Host "`n[!] Emergency account created. Copy the password now and store it securely offline."

# ---------------- 13) FINAL ----------------
Write-Host "`n[+] Hardening complete on $env:COMPUTERNAME ($DomainName)."
Write-Host "[+] A reboot is recommended to fully apply security options."
Write-Host "[!] After you store the emergency password offline, clear it from session memory."

# clear sensitive variables from memory
$securePwd = $null