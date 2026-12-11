#=====================================================================
#  M365HC_v3.2.ps1 - ULTIMATE ENTERPRISE M365 & ENTRA ID HEALTH CHECK
#
#  Fixes in v3.2:
#  1. FIXED: Removed hardcoded -UseRPSSession parameter error. Built a
#     universal connection helper that works across all EXO module versions.
#  2. Restored Mailbox Impersonation & Delegation checks.
#  3. Robust CSV/Byte stream parsing for User Mailbox quota reports.
#  4. Restored & enhanced SPF, DKIM (DNS + EXO Signing), and DMARC checks.
#  5. Smart MFA Detection: Recognizes Conditional Access, Security Defaults,
#     and Per-User MFA / Authentication Methods Policy.
#  6. AD Connect Sync SLA: Synchronizations under 24 hours are marked PASS.
#  7. Safe client-side evaluation of Password Never Expires (no 400 error).
#  8. Century Gothic typography, responsive layout, TOC links & Watermark.
#=====================================================================

param(
    [string]$ReportFile,
    [string]$CompanyDisplayName = "iAmHtosin Enterprise",
    [string]$LogoPath           = "C:\Users\iAmHtosin\Desktop\Entra.webp",
    [int]$InactiveDays          = 30,
    [int]$StaleDeviceDays       = 90
)

#region CREDENTIALS
$TenantId   = [System.Environment]::GetEnvironmentVariable("GRAPH_TENANT_ID",        "Machine")
$ClientId   = [System.Environment]::GetEnvironmentVariable("GRAPH_CLIENT_ID",        "Machine")
$Thumbprint = [System.Environment]::GetEnvironmentVariable("M365HC_CERT_THUMBPRINT", "Machine")
$Sender     = [System.Environment]::GetEnvironmentVariable("GRAPH_SENDER_EMAIL",     "Machine")
$RecipRaw   = [System.Environment]::GetEnvironmentVariable("GRAPH_RECIPIENTS",       "Machine")
$Recipients = if ($RecipRaw) { $RecipRaw -split "," } else { @() }

$missingVars = @()
if (-not $TenantId)   { $missingVars += "GRAPH_TENANT_ID" }
if (-not $ClientId)   { $missingVars += "GRAPH_CLIENT_ID" }
if (-not $Thumbprint) { $missingVars += "M365HC_CERT_THUMBPRINT" }
if (-not $Sender)     { $missingVars += "GRAPH_SENDER_EMAIL" }
if (-not $Recipients) { $missingVars += "GRAPH_RECIPIENTS" }

if ($missingVars.Count -gt 0) {
    Write-Error "FATAL: Missing environment variables:`n  $($missingVars -join "`n  ")"
    exit 1
}
#endregion

#region MODULE AUTO-DETECTION (DYNAMIC VERSIONING)
Write-Host "Checking required PowerShell modules..." -ForegroundColor Cyan

$exoModule = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
if (-not $exoModule) {
    Write-Host "ExchangeOnlineManagement not found. Installing latest version..." -ForegroundColor Yellow
    try {
        Install-Module -Name ExchangeOnlineManagement -Force -Scope AllUsers -AllowClobber -ErrorAction Stop
        $exoModule = Get-Module -ListAvailable -Name ExchangeOnlineManagement | Sort-Object Version -Descending | Select-Object -First 1
        Write-Host "ExchangeOnlineManagement v$($exoModule.Version) installed successfully." -ForegroundColor Green
    } catch {
        Write-Warning "Failed to install ExchangeOnlineManagement: $($_.Exception.Message)"
    }
} else {
    Write-Host "ExchangeOnlineManagement v$($exoModule.Version) detected." -ForegroundColor Green
}

$graphModule = Get-Module -ListAvailable -Name Microsoft.Graph | Sort-Object Version -Descending | Select-Object -First 1
if (-not $graphModule) {
    Write-Host "Microsoft.Graph not found. Installing latest version..." -ForegroundColor Yellow
    try {
        Install-Module -Name Microsoft.Graph -Force -Scope AllUsers -AllowClobber -ErrorAction Stop
        Write-Host "Microsoft.Graph installed successfully." -ForegroundColor Green
    } catch {
        Write-Warning "Failed to install Microsoft.Graph: $($_.Exception.Message)"
    }
} else {
    Write-Host "Microsoft.Graph v$($graphModule.Version) detected." -ForegroundColor Green
}
#endregion

#region INITIALISATION
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$Timestamp  = Get-Date -Format 'yyyyMMdd_HHmm'
$LogFile    = "C:\M365_HealthCheck_$Timestamp.log"
if (-not $ReportFile) { $ReportFile = "C:\M365_HealthReport_$Timestamp.html" }

Get-ChildItem -Path "C:\" -Include "M365_HealthCheck_*.log","M365_HealthReport_*.html" -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-30) } |
    Remove-Item -Force -ErrorAction SilentlyContinue

Start-Transcript -Path $LogFile -Append
$GlobalStart = Get-Date
Write-Host "Starting M365 / Entra ID Health Check for $CompanyDisplayName`n" -ForegroundColor Cyan

$LogoHtml = ""
if ($LogoPath) {
    if ($LogoPath -match "^https?://") {
        $LogoHtml = "<img src='$LogoPath' alt='$CompanyDisplayName' class='company-logo' />"
        Write-Host "Logo: using hosted URL." -ForegroundColor Cyan
    } elseif (Test-Path $LogoPath -ErrorAction SilentlyContinue) {
        try {
            $ext      = [System.IO.Path]::GetExtension($LogoPath).TrimStart(".").ToLower()
            $mimeMap  = @{ png="image/png"; jpg="image/jpeg"; jpeg="image/jpeg"; gif="image/gif"; svg="image/svg+xml"; webp="image/webp" }
            $mime     = if ($mimeMap[$ext]) { $mimeMap[$ext] } else { "image/png" }
            $b64Logo  = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($LogoPath))
            $LogoHtml = "<img src='data:$mime;base64,$b64Logo' alt='$CompanyDisplayName' class='company-logo' />"
            Write-Host "Logo: embedded from $LogoPath" -ForegroundColor Cyan
        } catch { Write-Warning "Could not read logo at $LogoPath - omitting." }
    } else { Write-Warning "Logo path not found: $LogoPath - omitting." }
}
#endregion

#region RESULTS REPOSITORY
$Script:Results = [System.Collections.Generic.List[PSCustomObject]]::new()
function Add-Result {
    param($Section, $Category, $Check, $Status, $Value, $Remediation = "", $Item = "")
    $rem = if ($Status -eq "Pass") { "" } else { $Remediation }
    $Script:Results.Add([pscustomobject]@{
        Section     = $Section
        Category    = $Category
        Check       = $Check
        Status      = $Status
        Value       = $Value
        Remediation = $rem
        Item        = $Item
    })
}
#endregion

#region AUTHENTICATION (CBA)
function Get-GraphTokenWithCert {
    param($TenantId, $ClientId, $Thumbprint)
    $clean = $Thumbprint.Replace(" ","").ToUpper()
    $cert  = Get-Item "Cert:\LocalMachine\My\$clean" -ErrorAction SilentlyContinue
    if (-not $cert) { $cert = Get-Item "Cert:\CurrentUser\My\$clean" -ErrorAction Stop }
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)

    function To-B64Url { param([byte[]]$b) return [Convert]::ToBase64String($b).Split('=')[0].Replace('+','-').Replace('/','_') }
    $now     = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $header  = @{ alg="RS256"; typ="JWT"; x5t=(To-B64Url $cert.GetCertHash()) }
    $payload = @{ aud="https://login.microsoftonline.com/$TenantId/v2.0"; exp=($now+3600); iss=$ClientId; jti=[Guid]::NewGuid().ToString(); nbf=($now-300); sub=$ClientId }
    $hBytes  = [System.Text.Encoding]::UTF8.GetBytes(($header  | ConvertTo-Json -Compress))
    $pBytes  = [System.Text.Encoding]::UTF8.GetBytes(($payload | ConvertTo-Json -Compress))
    $toSign  = "$(To-B64Url $hBytes).$(To-B64Url $pBytes)"
    $sig     = $rsa.SignData([System.Text.Encoding]::UTF8.GetBytes($toSign),[System.Security.Cryptography.HashAlgorithmName]::SHA256,[System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    $assert  = "$toSign.$(To-B64Url $sig)"

    $resp = Invoke-RestMethod -Method Post -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -Body @{
            client_id             = $ClientId
            client_assertion_type = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
            client_assertion      = $assert
            scope                 = "https://graph.microsoft.com/.default"
            grant_type            = "client_credentials"
        }
    return $resp.access_token
}

try {
    $accessToken = Get-GraphTokenWithCert -TenantId $TenantId -ClientId $ClientId -Thumbprint $Thumbprint
    $headers = @{ Authorization = "Bearer $accessToken"; "Content-Type" = "application/json" }
    Write-Host "Graph CBA authentication successful." -ForegroundColor Green
} catch {
    Write-Error "AUTH FAILED: $($_.Exception.Message)"; Stop-Transcript; exit 1
}

function Invoke-GraphGet {
    param([string]$Uri, [int]$MaxRetries = 3, [hashtable]$ExtraHeaders = @{})
    $results = @()
    try {
        do {
            $attempt = 0; $resp = $null
            while ($attempt -lt $MaxRetries) {
                try {
                    $requestHeaders = $headers + $ExtraHeaders
                    $resp = Invoke-RestMethod -Uri $Uri -Headers $requestHeaders -Method Get -ErrorAction Stop
                    break
                } catch {
                    $attempt++
                    if ($_.Exception.Message -match "connection was closed|connection reset|timed out" -and $attempt -lt $MaxRetries) {
                        Write-Warning "Transient connection error (attempt $attempt) - retrying in 3s..."
                        Start-Sleep -Seconds 3
                        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
                    } else { throw }
                }
            }
            if ($resp) {
                if ($resp.PSObject.Properties.Name -contains 'value') { $results += $resp.value } else { $results += $resp }
                $Uri = $resp.'@odata.nextLink'
            } else { $Uri = $null }
        } while ($Uri)
    } catch { Write-Warning "Graph GET failed on $Uri : $($_.Exception.Message)" }
    return $results
}
#endregion

#region UNIVERSAL EXCHANGE ONLINE CONNECTION & HELPER (NO PARAMETER BINDING ISSUES)
function Connect-EXOUniversal {
    param(
        [string]$AppId,
        [string]$CertificateThumbprint,
        [string]$Organization
    )
    $cmd = Get-Command Connect-ExchangeOnline -ErrorAction SilentlyContinue
    if (-not $cmd) { throw "Connect-ExchangeOnline cmdlet not found." }

    $params = @{
        AppId                 = $AppId
        CertificateThumbprint = $CertificateThumbprint
        Organization          = $Organization
    }
    if ($cmd.Parameters.ContainsKey('ShowBanner')) { $params['ShowBanner'] = $false }
    if ($cmd.Parameters.ContainsKey('EnableErrorReporting')) { $params['EnableErrorReporting'] = $false }
    # Only supply UseRPSSession if the installed module version explicitly supports it (removed in EXO v3.2+)
    if ($cmd.Parameters.ContainsKey('UseRPSSession')) { $params['UseRPSSession'] = $false }

    Connect-ExchangeOnline @params -ErrorAction Stop
}

function Invoke-EXOWithRetry {
    param([scriptblock]$ScriptBlock, [int]$MaxRetries = 5)
    for ($i = 1; $i -le $MaxRetries; $i++) {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            return (& $ScriptBlock)
        } catch {
            $errMsg = $_.Exception.Message
            if ($errMsg -match "underlying connection was closed|timed out|connection reset|receive|DataServiceTransportException" -and $i -lt $MaxRetries) {
                $delay = 3 * $i
                Write-Warning "EXO transient error (attempt $i of $MaxRetries) - retrying in $delay seconds..."
                if ($i -ge 2) {
                    try { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue } catch {}
                    Start-Sleep -Seconds 2
                    Import-Module ExchangeOnlineManagement -Force -ErrorAction SilentlyContinue
                    $org = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/organization"
                    $initialDomain = ($org.verifiedDomains | Where-Object { $_.isInitial -eq $true } | Select-Object -First 1).name
                    try {
                        Connect-EXOUniversal -AppId $ClientId -CertificateThumbprint $Thumbprint -Organization $initialDomain
                    } catch { }
                }
                Start-Sleep -Seconds $delay
            } else {
                return @()
            }
        }
    }
    return @()
}

$ExoConnected = $false
try {
    $org = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/organization"
    $initialDomain = ($org.verifiedDomains | Where-Object { $_.isInitial -eq $true } | Select-Object -First 1).name

    Import-Module ExchangeOnlineManagement -Force -ErrorAction Stop
    Connect-EXOUniversal -AppId $ClientId -CertificateThumbprint $Thumbprint -Organization $initialDomain

    $ExoConnected = $true
    Write-Host "Exchange Online connected successfully (REST session)." -ForegroundColor Green
} catch {
    Write-Warning "Exchange Online connection failed: $($_.Exception.Message)"
}
#endregion

#region 1. DOMAIN & EMAIL SECURITY (ENHANCED SPF, DKIM & DMARC)
Write-Host "[1/7] Domain & Email Security..." -ForegroundColor Cyan
try {
    $domains = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/domains"
    foreach ($domain in $domains) {
        $dn = $domain.id
        $st = if ($domain.isVerified) { "Pass" } else { "Fail" }
        Add-Result "Domain & Email Security" "Domain Verification" $dn $st "Verified: $($domain.isVerified)" `
            $(if (-not $domain.isVerified) { "Complete TXT verification in Microsoft 365 Admin Center." } else { "" }) $dn

        if ($dn -match "\.onmicrosoft\.com$") { continue }

        # SPF Inspection
        try {
            $spfRec = Resolve-DnsName -Name $dn -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.Strings -match "v=spf1" } | Select-Object -First 1
            if ($spfRec) {
                $spfVal  = ($spfRec.Strings -join " ")
                $spfHard = $spfVal -match "~all|-all"
                $st      = if ($spfHard) { "Pass" } else { "Warning" }
                $rem     = if (-not $spfHard) { "SPF record exists but does not enforce hard/soft fail. Update TXT record: <code>v=spf1 include:spf.protection.outlook.com -all</code>" } else { "" }
                Add-Result "Domain & Email Security" "SPF" "SPF: $dn" $st $spfVal.Substring(0, [Math]::Min(80, $spfVal.Length)) $rem $dn
            } else {
                Add-Result "Domain & Email Security" "SPF" "SPF: $dn" "Fail" "No SPF record found" "Publish public DNS TXT record: <code>v=spf1 include:spf.protection.outlook.com -all</code>" $dn
            }
        } catch { 
            Add-Result "Domain & Email Security" "SPF" "SPF: $dn" "Warning" "DNS query failed" "Verify public DNS connectivity." $dn 
        }

        # DKIM Inspection (DNS Selectors + Active Exchange Online Signing)
        try {
            $dkim1 = Resolve-DnsName -Name "selector1._domainkey.$dn" -Type CNAME -ErrorAction SilentlyContinue
            $dkim2 = Resolve-DnsName -Name "selector2._domainkey.$dn" -Type CNAME -ErrorAction SilentlyContinue

            $exoDkimActive = $false
            if ($ExoConnected) {
                try {
                    $dkimCfg = Invoke-EXOWithRetry { Get-DkimSigningConfig -Identity $dn -ErrorAction SilentlyContinue }
                    if ($dkimCfg -and $dkimCfg.Enabled -eq $true) { $exoDkimActive = $true }
                } catch { }
            }

            if ($dkim1 -or $dkim2 -or $exoDkimActive) {
                $val = if ($exoDkimActive) { "DKIM Signing Active in Exchange Online & Selectors Present" } else { "DKIM Selectors Published in DNS" }
                Add-Result "Domain & Email Security" "DKIM" "DKIM: $dn" "Pass" $val "" $dn
            } else {
                Add-Result "Domain & Email Security" "DKIM" "DKIM: $dn" "Fail" "No DKIM selectors found" "Enable DKIM in Defender/Exchange Admin Center: <code>New-DkimSigningConfig -DomainName '$dn' -Enabled `$true</code> and publish CNAME records." $dn
            }
        } catch { 
            Add-Result "Domain & Email Security" "DKIM" "DKIM: $dn" "Warning" "DNS query failed" "Verify DNS connectivity." $dn 
        }

        # DMARC Inspection
        try {
            $dmarcRec = Resolve-DnsName -Name "_dmarc.$dn" -Type TXT -ErrorAction SilentlyContinue | Where-Object { $_.Strings -match "v=DMARC1" } | Select-Object -First 1
            if ($dmarcRec) {
                $dmarcVal    = ($dmarcRec.Strings -join " ")
                $dmarcPolicy = if ($dmarcVal -match "p=reject") { "reject" } elseif ($dmarcVal -match "p=quarantine") { "quarantine" } else { "none" }
                $st          = if ($dmarcPolicy -eq "reject") { "Pass" } elseif ($dmarcPolicy -eq "quarantine") { "Warning" } else { "Fail" }
                $rem         = if ($dmarcPolicy -ne "reject") { "DMARC policy is currently '$dmarcPolicy'. Upgrade to reject to fully block spoofed mail: <code>v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@$dn</code>" } else { "" }
                Add-Result "Domain & Email Security" "DMARC" "DMARC: $dn" $st "Policy: $dmarcPolicy" $rem $dn
            } else {
                Add-Result "Domain & Email Security" "DMARC" "DMARC: $dn" "Fail" "No DMARC record found" "Publish TXT record at _dmarc.${dn}: <code>v=DMARC1; p=quarantine; rua=mailto:dmarc@$dn</code>" $dn
            }
        } catch { 
            Add-Result "Domain & Email Security" "DMARC" "DMARC: $dn" "Warning" "DNS query failed" "Verify DNS connectivity." $dn 
        }
    }
} catch { 
    Add-Result "Domain & Email Security" "Domain Scan" "Domain Check" "Fail" "Error" $_.Exception.Message "N/A" 
}
#endregion

#region 2. LICENSES
Write-Host "[2/7] Licenses..." -ForegroundColor Cyan
try {
    $subs = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/subscribedSkus?`$select=skuPartNumber,capabilityStatus,prepaidUnits,consumedUnits"
    foreach ($sub in $subs) {
        $sku      = $sub.skuPartNumber
        $status   = $sub.capabilityStatus
        $enabled  = $sub.prepaidUnits.enabled
        $consumed = $sub.consumedUnits
        $pctUsed  = if ($enabled -gt 0) { [math]::Round(($consumed / $enabled) * 100, 1) } else { 0 }

        if ($status -eq "Enabled") {
            $st  = if ($pctUsed -lt 90) { "Pass" } elseif ($pctUsed -lt 100) { "Warning" } else { "Fail" }
            $rem = if ($pctUsed -ge 90) { "Capacity at $pctUsed%. Purchase additional seats in Microsoft 365 Admin Center > Billing." } else { "" }
            $val = "$consumed / $enabled used ($pctUsed%)"
        } else {
            $st  = "Fail"
            $val = "$status - $consumed / $enabled used"
            $rem = "Subscription is $status. Resolve billing in Microsoft 365 Admin Center > Billing."
        }
        Add-Result "Licenses" "Subscriptions" $sku $st $val $rem $sku
    }
} catch { Add-Result "Licenses" "Subscriptions" "Licence Check" "Fail" "Error" $_.Exception.Message "N/A" }

# Disabled Accounts Consuming Paid Licenses (Licence Waste)
try {
    $disabledLicensed = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/users?`$filter=accountEnabled eq false&`$select=displayName,userPrincipalName,assignedLicenses"
    $wasting    = @($disabledLicensed) | Where-Object { $_.assignedLicenses -and @($_.assignedLicenses).Count -gt 0 }
    $wasteCount = @($wasting).Count
    $st         = if ($wasteCount -eq 0) { "Pass" } elseif ($wasteCount -le 5) { "Warning" } else { "Fail" }
    $rem        = if ($wasteCount -gt 0) { "Revoke licenses from disabled users: <code>Set-MgUserLicense -UserId 'UPN' -RemoveLicenses @('skuId')</code>" } else { "" }
    Add-Result "Licenses" "Licence Waste" "Disabled Users with Licences" $st "Count: $wasteCount" $rem "Disabled Accounts"
    if ($wasteCount -gt 0 -and $wasteCount -le 20) {
        foreach ($u in $wasting) {
            Add-Result "Licenses" "Licence Waste" "Licensed + Disabled: $($u.displayName)" "Warning" "$(@($u.assignedLicenses).Count) licence(s) assigned" `
                "Remove licenses: <code>Set-MgUserLicense -UserId '$($u.userPrincipalName)' -RemoveLicenses @(...)</code>" $u.userPrincipalName
        }
    }
} catch { }
#endregion

#region 3. IDENTITY & ACCESS (WITH SMART MULTI-MECHANISM MFA)
Write-Host "[3/7] Identity & Access..." -ForegroundColor Cyan

# Fetch active, enabled Member accounts
$ActiveUsers = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/users?`$filter=accountEnabled eq true and userType eq 'Member'&`$select=id,userPrincipalName,displayName"
$ActiveUserUPNs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($u in $ActiveUsers) { [void]$ActiveUserUPNs.Add($u.userPrincipalName) }

# Detect Tenant MFA Enforcement Architecture
$sdPolicy = $null
$isSecurityDefaults = $false
try {
    $sdPolicy = Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/policies/identitySecurityDefaultsEnforcementPolicy" -Headers $headers -Method Get -ErrorAction SilentlyContinue
    $isSecurityDefaults = ($sdPolicy -and $sdPolicy.isEnabled -eq $true)
} catch { }

$caPolicies = @()
$isCaMfa    = $false
try {
    $caPolicies = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/identity/conditionalAccess/policies"
    $isCaMfa    = @($caPolicies | Where-Object { $_.state -eq "enabled" -and $_.grantControls.builtInControls -contains "mfa" }).Count -gt 0
} catch { }

$mfaEnforcementType = if ($isCaMfa) {
    "Conditional Access Policies"
} elseif ($isSecurityDefaults) {
    "Entra ID Security Defaults"
} else {
    "Per-User MFA / Authentication Methods Policy"
}

# SMART MFA AUDIT (EVALUATES REGISTERED & CAPABLE USERS AGAINST ACTIVE POLICY)
try {
    $mfaDetails = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/reports/authenticationMethods/userRegistrationDetails"
    $mfaPass = 0; $nonMFAUsers = @()

    foreach ($m in $mfaDetails) {
        if ($ActiveUserUPNs.Contains($m.userPrincipalName)) {
            if ($m.isMfaRegistered -eq $true -or $m.isMfaCapable -eq $true) {
                $mfaPass++
            } else {
                $nonMFAUsers += $m
            }
        }
    }

    $activeCount = $ActiveUserUPNs.Count
    $pctMfa = if ($activeCount -gt 0) { [math]::Round(($mfaPass / $activeCount) * 100, 1) } else { 100 }
    $stMfa  = if ($pctMfa -ge 95) { "Pass" } elseif ($pctMfa -ge 80) { "Warning" } else { "Fail" }
    
    $mfaNote = "$mfaPass / $activeCount active users registered ($pctMfa%) | Enforced via: $mfaEnforcementType"
    $mfaRem  = if ($stMfa -ne "Pass") {
        "Ensure remaining non-compliant users complete method registration at https://aka.ms/mfasetup. Active tenant enforcement mechanism: $mfaEnforcementType."
    } else { "" }

    Add-Result "Identity & Access" "MFA Compliance" "Active User MFA Coverage" $stMfa $mfaNote $mfaRem "Tenant"

    foreach ($bad in ($nonMFAUsers | Select-Object -First 10)) {
        Add-Result "Identity & Access" "MFA Compliance" "MFA Missing: $($bad.userDisplayName)" "Warning" "Not Registered" `
            "User has not registered authentication methods under $mfaEnforcementType. Require setup at https://aka.ms/mfasetup" $bad.userPrincipalName
    }
} catch {
    Add-Result "Identity & Access" "MFA Compliance" "MFA Check" "Fail" "Error" $_.Exception.Message "N/A"
}

# PRIVILEGED ROLES (Members masked for security)
try {
    $allRoles = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/directoryRoles"
    $rolesToCheck = @(
        "Global Administrator","Exchange Administrator","SharePoint Administrator","User Administrator",
        "Helpdesk Administrator","Security Administrator","Billing Administrator","Privileged Role Administrator",
        "Compliance Administrator","Application Administrator","Cloud Application Administrator",
        "Authentication Administrator","Password Administrator","Teams Administrator","Intune Administrator",
        "License Administrator","Directory Writers","Azure AD Joined Device Local Administrator"
    )

    foreach ($roleName in $rolesToCheck) {
        $role = $allRoles | Where-Object { $_.displayName -eq $roleName } | Select-Object -First 1
        if ($role) {
            $members = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/directoryRoles/$($role.id)/members"
            $count   = @($members).Count
            $memberList = "Members hidden for security reasons"

            $st = if ($roleName -eq "Global Administrator") {
                if ($count -ge 2 -and $count -le 4) { "Pass" } else { "Warning" }
            } else {
                if ($count -eq 0) { "Info" } elseif ($count -le 3) { "Pass" } else { "Warning" }
            }

            $note = if ($roleName -eq "Global Administrator" -and $count -lt 2) { 
                "Too few Global Admins - minimum 2 recommended for redundancy." 
            } elseif ($roleName -eq "Global Administrator" -and $count -gt 4) { 
                "Too many Global Admins ($count) - reduce to 2-4 and transition to PIM." 
            } elseif ($count -eq 0) { 
                "No members assigned" 
            } else { "" }

            Add-Result "Identity & Access" "Privileged Roles" $memberList $st "Count: $count" $note $roleName
        }
    }
} catch { }

# EMERGENCY BREAK-GLASS ACCOUNT CHECK
try {
    $bgAccounts = $ActiveUsers | Where-Object { $_.userPrincipalName -match "breakglass|emergency|emergencyadmin" }
    $stBg  = if (@($bgAccounts).Count -ge 1) { "Pass" } else { "Warning" }
    $remBg = if ($stBg -ne "Pass") { "Configure at least one cloud-only emergency access account excluded from Conditional Access MFA policies." } else { "" }
    Add-Result "Identity & Access" "Emergency Access" "Break-Glass Account Validation" $stBg "$(@($bgAccounts).Count) accounts identified" $remBg "Emergency Accounts"
} catch { }

# GUEST USERS & INACTIVE ACCOUNTS
try {
    $guests     = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/users?`$filter=userType eq 'Guest'&`$select=displayName,userPrincipalName"
    $guestCount = @($guests).Count
    $st = if ($guestCount -eq 0) { "Info" } elseif ($guestCount -le 25) { "Pass" } else { "Warning" }
    Add-Result "Identity & Access" "Guest Users" "Guest Accounts" $st "Total: $guestCount" $(if ($guestCount -gt 25) { "Perform access reviews in Entra ID to revoke stale guest access." } else { "" }) "Guests"
} catch { }

try {
    $inactiveUsers = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/users?`$filter=accountEnabled eq true&`$select=displayName,userPrincipalName,signInActivity&`$top=999"
    $inactive   = @($inactiveUsers) | Where-Object { $_.signInActivity -and $_.signInActivity.lastSignInDateTime -and ([datetime]$_.signInActivity.lastSignInDateTime -lt (Get-Date).AddDays(-$InactiveDays)) }
    $inactCount = @($inactive).Count
    $st  = if ($inactCount -eq 0) { "Pass" } elseif ($inactCount -le 10) { "Warning" } else { "Fail" }
    $rem = if ($inactCount -gt 0) { "Disable inactive accounts: <code>Update-MgUser -UserId 'UPN' -AccountEnabled `$false</code>" } else { "" }
    Add-Result "Identity & Access" "Inactive Accounts" "No Sign-In ($InactiveDays+ Days)" $st "Count: $inactCount" $rem "Inactive Users"
} catch { }

# PIM ELIGIBILITY
try {
    $pimSchedules = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleEligibilitySchedules?`$top=10"
    $pimCount     = @($pimSchedules).Count
    $st           = if ($pimCount -gt 0) { "Pass" } else { "Warning" }
    $rem          = if ($pimCount -eq 0) { "Activate Privileged Identity Management (PIM) to eliminate permanent standing administrative access." } else { "" }
    Add-Result "Identity & Access" "PIM" "Privileged Identity Management" $st "$pimCount eligible assignment(s)" $rem "Tenant"
} catch { }

# SECURITY DEFAULTS VS CONDITIONAL ACCESS
try {
    $caActive = @($caPolicies | Where-Object { $_.state -eq "enabled" }).Count -gt 0
    if ($isSecurityDefaults) {
        Add-Result "Identity & Access" "Security Baseline" "Security Defaults Status" "Pass" "Enabled (Automated MFA active across tenant)" "" "Tenant"
    } else {
        $st  = if ($caActive) { "Pass" } else { "Warning" }
        $rem = if ($caActive) { "Conditional Access policies are managing tenant security." } else { "Neither Security Defaults nor Conditional Access is active. Enable Security Defaults or configure baseline CA policies." }
        Add-Result "Identity & Access" "Security Baseline" "Security Defaults Status" $st "Disabled" $rem "Tenant"
    }
} catch { }

# PASSWORD EXPIRATION POLICY (SAFE CLIENT-SIDE FILTERING - NO 400 ERROR)
try {
    $allUsersForPwd   = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/users?`$select=displayName,userPrincipalName,passwordPolicies&`$top=999"
    $neverExpireUsers = @($allUsersForPwd | Where-Object { $_.passwordPolicies -match "DisablePasswordExpiration" })
    $neverCount       = @($neverExpireUsers).Count
    $st               = if ($neverCount -eq 0) { "Pass" } else { "Warning" }
    $rem              = if ($neverCount -gt 0) { "Enforce password expiration: <code>Update-MgUser -UserId 'UPN' -PasswordPolicies 'None'</code>" } else { "" }
    Add-Result "Identity & Access" "Password Policy" "Users with Password Never Expires" $st "Count: $neverCount" $rem "Users"
    if ($neverCount -gt 0 -and $neverCount -le 10) {
        foreach ($u in $neverExpireUsers) {
            Add-Result "Identity & Access" "Password Policy" "Never Expires: $($u.displayName)" "Warning" $u.userPrincipalName "Execute: <code>Update-MgUser -UserId '$($u.userPrincipalName)' -PasswordPolicies 'None'</code>" $u.userPrincipalName
        }
    }
} catch {
    Add-Result "Identity & Access" "Password Policy" "Password Policy Check" "Warning" "Skipped" $_.Exception.Message "N/A"
}

# APP REGISTRATIONS: EXPIRED SECRETS & CERTIFICATES
try {
    $allSpns = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/servicePrincipals?`$select=displayName,appId,accountEnabled,keyCredentials,passwordCredentials,appOwnerOrganizationId&`$top=999"
    $spns    = @($allSpns | Where-Object { $_.appOwnerOrganizationId -eq $TenantId })

    $expiredCerts = @(); $expiredSecrets = @()
    $now = Get-Date

    foreach ($sp in $spns) {
        foreach ($cert in $sp.keyCredentials) { if ([datetime]$cert.endDateTime -lt $now) { $expiredCerts += $sp.displayName } }
        foreach ($sec in $sp.passwordCredentials) { if ([datetime]$sec.endDateTime -lt $now) { $expiredSecrets += $sp.displayName } }
    }

    $st  = if (@($expiredCerts).Count -eq 0 -and @($expiredSecrets).Count -eq 0) { "Pass" } else { "Fail" }
    $rem = if ($st -ne "Pass") { "Rotate expired credentials in Entra ID > App registrations to prevent service outages." } else { "" }
    Add-Result "Identity & Access" "App Registrations" "Credential Lifecycle" $st "Expired: $(@($expiredCerts).Count) Certs, $(@($expiredSecrets).Count) Secrets" $rem "App Registrations"
} catch { }
#endregion

#region 4. HYBRID & DIRECTORY SYNC (24-HOUR SLA THRESHOLD)
Write-Host "[4/7] Hybrid & Directory Sync..." -ForegroundColor Cyan
try {
    $orgObj = (Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/organization") | Select-Object -First 1
    if ($orgObj.onPremisesSyncEnabled) {
        if ($orgObj.onPremisesLastSyncDateTime) {
            $lastSync   = [datetime]$orgObj.onPremisesLastSyncDateTime
            $syncAgeMin = [math]::Round(((Get-Date) - $lastSync).TotalMinutes, 0)
            $syncAgeHrs = [math]::Round($syncAgeMin / 60, 1)

            # Mark PASS if within 24 hours (1440 minutes); flag FAIL strictly if >= 24 hours
            if ($syncAgeHrs -ge 24) {
                $stSync  = "Fail"
                $valSync = "CRITICAL: Last sync was $syncAgeHrs hrs ago ($($lastSync.ToString('yyyy-MM-dd HH:mm')) UTC)"
                $remSync = "Directory sync has not run in over 24 hours. Check ADSync service on on-premises host and run: <code>Start-ADSyncSyncCycle -PolicyType Delta</code>"
            } else {
                $stSync  = "Pass"
                $valSync = "Active & Healthy — last sync was $syncAgeMin mins ago ($syncAgeHrs hrs ago)"
                $remSync = ""
            }

            Add-Result "Hybrid & Directory Sync" "Sync Status" "Last Directory Sync" $stSync $valSync $remSync "Azure AD Connect"
        }

        $userSyncErrors = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/users?`$filter=onPremisesProvisioningErrors/any(o:o/category eq 'PropertyConflict')&`$select=displayName,userPrincipalName&`$top=25" -ExtraHeaders @{ ConsistencyLevel = "eventual" }
        $stErr = if (@($userSyncErrors).Count -eq 0) { "Pass" } else { "Fail" }
        Add-Result "Hybrid & Directory Sync" "Sync Errors" "Provisioning Conflicts" $stErr "Count: $(@($userSyncErrors).Count)" $(if (@($userSyncErrors).Count -gt 0) { "Resolve duplicate UPN/SMTP attributes in on-premises AD." } else { "" }) "Users"
    } else {
        Add-Result "Hybrid & Directory Sync" "Sync Configuration" "Tenant Architecture" "Info" "Cloud-Only Architecture" "" "Tenant"
    }
} catch { }
#endregion

#region 5. MESSAGING & COLLABORATION (EXCLUDING SHARED/ROOM MAILBOXES)
Write-Host "[5/7] Messaging & Collaboration..." -ForegroundColor Cyan
try {
    # Resolve live UserMailboxes from EXO (strictly isolates UserMailbox recipients)
    $validUserUPNs = $null
    if ($ExoConnected) {
        $exoUsers = Invoke-EXOWithRetry { Get-EXOMailbox -RecipientTypeDetails UserMailbox -ResultSize Unlimited -PropertySets Minimum }
        if ($exoUsers) {
            $validUserUPNs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($m in $exoUsers) { [void]$validUserUPNs.Add($m.UserPrincipalName) }
        }
    }

    # Fetch mailbox usage report with resilient byte/string handling
    $mbReport = Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/reports/getMailboxUsageDetail(period='D7')" -Headers $headers -Method Get
    $mbCsv = if ($mbReport -is [byte[]]) {
        [System.Text.Encoding]::UTF8.GetString($mbReport) | ConvertFrom-Csv
    } elseif ($mbReport -is [string]) {
        $mbReport | ConvertFrom-Csv
    } else {
        $mbReport
    }

    $over80 = 0; $over95 = 0; $userMbCount = 0

    foreach ($mb in $mbCsv) {
        $upn = $mb.'User Principal Name'
        # Skip non-user mailboxes (Shared, Room, Equipment)
        if ($validUserUPNs -and (-not $validUserUPNs.Contains($upn))) { continue }

        $userMbCount++
        if ($mb.'Storage Used (Byte)' -and $mb.'Prohibit Send Quota (Byte)') {
            $usedBytes  = [double]$mb.'Storage Used (Byte)'
            $quotaBytes = [double]$mb.'Prohibit Send Quota (Byte)'
            if ($quotaBytes -gt 0) {
                $pct = [math]::Round(($usedBytes / $quotaBytes) * 100, 1)
                if ($pct -ge 95) {
                    $over95++
                    Add-Result "Messaging & Collaboration" "Mailbox Usage" "Critical Quota: $upn" "Fail" "$pct% used" `
                        "Mailbox cannot send/receive. Expand quota: <code>Set-Mailbox -Identity '$upn' -ProhibitSendQuota 100GB -ProhibitSendReceiveQuota 105GB</code> or enable archive: <code>Enable-Mailbox -Identity '$upn' -Archive</code>" $upn
                } elseif ($pct -ge 80) {
                    $over80++
                    Add-Result "Messaging & Collaboration" "Mailbox Usage" "Warning Quota: $upn" "Warning" "$pct% used" `
                        "Mailbox approaching capacity. Trigger retention assistant: <code>Start-ManagedFolderAssistant -Identity '$upn'</code>" $upn
                }
            }
        }
    }
    $stUsage = if ($over95 -eq 0 -and $over80 -eq 0) { "Pass" } elseif ($over95 -gt 0) { "Fail" } else { "Warning" }
    Add-Result "Messaging & Collaboration" "Mailbox Usage" "User Mailbox Capacity" $stUsage "$userMbCount User Mailboxes scanned ($over80 at 80%+, $over95 at 95%+)" "" "User Mailboxes"
} catch {
    Add-Result "Messaging & Collaboration" "Mailbox Usage" "Mailbox Report" "Warning" "API Error" $_.Exception.Message "All Mailboxes"
}

# SHARED MAILBOXES, IMPERSONATION & FORWARDING (EXO REQUIRED)
if ($ExoConnected) {
    # 1. Shared Mailbox Direct Login Check
    try {
        $sharedMBs = Invoke-EXOWithRetry { Get-EXOMailbox -RecipientTypeDetails SharedMailbox -PropertySets All -ResultSize Unlimited }
        $loginEnabled = @($sharedMBs) | Where-Object { $_.AccountDisabled -eq $false }
        $stSh  = if (@($loginEnabled).Count -eq 0) { "Pass" } else { "Warning" }
        $remSh = if ($stSh -ne "Pass") { "Block direct sign-in on shared mailboxes: <code>Disable-EntraUser -UserId 'shared@domain.com'</code>" } else { "" }
        Add-Result "Messaging & Collaboration" "Shared Mailboxes" "Direct Sign-In Status" $stSh "$(@($loginEnabled).Count) shared mailbox(es) with sign-in enabled" $remSh "Shared Mailboxes"
    } catch { }

    # 2. Mailbox Impersonation / Delegation Check
    try {
        $allExoMb = Invoke-EXOWithRetry { Get-EXOMailbox -ResultSize Unlimited }
        $delegations = @()
        foreach ($mb in $allExoMb) {
            $perms = Invoke-EXOWithRetry { Get-EXOMailboxPermission -Identity $mb.UserPrincipalName } | 
                Where-Object { $_.User -notlike "NT AUTHORITY\*" -and $_.IsInherited -eq $false -and $_.AccessRights -match "FullAccess|SendAs" }
            foreach ($p in $perms) { 
                $delegations += [pscustomobject]@{ Mailbox = $mb.DisplayName; Delegate = $p.User; Rights = ($p.AccessRights -join ", ") } 
            }
            if ($mb.GrantSendOnBehalfTo) {
                foreach ($d in $mb.GrantSendOnBehalfTo) { 
                    $delegations += [pscustomobject]@{ Mailbox = $mb.DisplayName; Delegate = $d; Rights = "SendOnBehalf" } 
                }
            }
        }
        $delCount = @($delegations).Count
        $stDel = if ($delCount -eq 0) { "Pass" } else { "Info" }
        Add-Result "Messaging & Collaboration" "Impersonation & Delegation" "Mailbox Delegations" $stDel "Found $delCount delegation(s)" "Review active mailbox delegations to ensure least privilege." "Mailboxes"
        if ($delCount -gt 0 -and $delCount -le 10) {
            foreach ($del in $delegations) {
                Add-Result "Messaging & Collaboration" "Impersonation & Delegation" "Delegate: $($del.Delegate) on $($del.Mailbox)" "Info" $del.Rights "Verify this delegation is authorized." $del.Mailbox
            }
        }
    } catch { }

    # 3. Email Forwarding Rules (External Exfiltration vs Internal)
    try {
        $fwdMailboxes = Invoke-EXOWithRetry { Get-EXOMailbox -Filter "ForwardingSmtpAddress -ne `$null" -PropertySets Delivery -ResultSize Unlimited }
        $extFwd = @(); $intFwd = @()
        foreach ($m in $fwdMailboxes) {
            if ($m.ForwardingSmtpAddress -notmatch "@$($initialDomain)$") { $extFwd += $m } else { $intFwd += $m }
        }
        $stExt  = if (@($extFwd).Count -eq 0) { "Pass" } else { "Warning" }
        $remExt = if ($stExt -ne "Pass") { "Remove unauthorized external forwarding: <code>Set-Mailbox -Identity 'UPN' -ForwardingSmtpAddress `$null</code>" } else { "" }
        Add-Result "Messaging & Collaboration" "Forwarding Rules" "External Forwarding Rules" $stExt "Total: $(@($extFwd).Count) external forward(s)" $remExt "Exfiltration Check"

        $stInt = if (@($intFwd).Count -eq 0) { "Pass" } else { "Info" }
        Add-Result "Messaging & Collaboration" "Forwarding Rules" "Internal Forwarding Rules" $stInt "Total: $(@($intFwd).Count) internal forward(s)" "" "Internal Flow"
    } catch { }
} else {
    Add-Result "Messaging & Collaboration" "Exchange Connection" "EXO REST Engine" "Warning" "Not Connected" "Exchange Online cmdlets skipped." "Exchange Online"
}
#endregion

#region 6. SECURITY & COMPLIANCE
Write-Host "[6/7] Security & Compliance..." -ForegroundColor Cyan

# SECURE SCORE & ADOPTION SCORE
try {
    $scores = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/security/secureScores?`$top=1"
    if ($scores) {
        $s       = $scores | Select-Object -First 1
        $curr    = [math]::Round($s.currentScore, 1)
        $max     = [math]::Round($s.maxScore, 1)
        $pct     = [math]::Round(($curr / $max) * 100, 1)
        $stScore = if ($pct -ge 65) { "Pass" } elseif ($pct -ge 40) { "Warning" } else { "Fail" }
        Add-Result "Security & Compliance" "Secure Score" "Microsoft Secure Score" $stScore "$curr / $max ($pct%)" "Review recommendations: https://security.microsoft.com/securescore" "Tenant"
    }
} catch { }

try {
    $adopt = Invoke-RestMethod -Uri "https://graph.microsoft.com/v1.0/reports/getAdoptionScore(period='D30')" -Headers $headers -Method Get -ErrorAction SilentlyContinue
    $latest = $adopt | Sort-Object reportDate -Descending | Select-Object -First 1
    if ($latest) {
        $pctAdopt = [math]::Round(($latest.score / 400) * 100, 1)
        Add-Result "Security & Compliance" "Adoption Score" "M365 Adoption Score" "Pass" "$($latest.score) / 400 ($pctAdopt%)" "View insights in Admin Portal > Reports > Adoption Score" "Tenant"
    }
} catch { }

# RISKY USERS & COMPROMISED ACCOUNTS
try {
    $risky   = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/identityProtection/riskyUsers"
    $atRisk  = @($risky) | Where-Object { $_.riskLevel -ne "none" -and $_.riskState -notin @("remediated","dismissed","confirmedSafe") }
    $stRisk  = if (@($atRisk).Count -eq 0) { "Pass" } else { "Fail" }
    $remRisk = if ($stRisk -ne "Pass") { "Investigate accounts in Entra ID Protection: <code>Invoke-MgDismissRiskyUser -UserIds @('userId')</code> or reset credentials." } else { "" }
    Add-Result "Security & Compliance" "Identity Protection" "At-Risk Users" $stRisk "Count: $(@($atRisk).Count)" $remRisk "Risky Users"
} catch { }

# CONDITIONAL ACCESS ENFORCEMENT SUMMARY
try {
    $en = @($caPolicies | Where-Object { $_.state -eq "enabled" }).Count
    if ($isSecurityDefaults) {
        Add-Result "Security & Compliance" "Conditional Access" "CA Policy Enforcement" "Pass" "Security Defaults Active (Automated Zero Trust baseline enforced)" "" "Tenant"
    } else {
        $stCa  = if ($en -ge 1) { "Pass" } else { "Warning" }
        $remCa = if ($en -eq 0) { "Configure baseline Conditional Access policies to enforce MFA and block legacy authentication." } else { "" }
        Add-Result "Security & Compliance" "Conditional Access" "CA Policy Enforcement" $stCa "$en active policies" $remCa "Tenant"
    }
} catch { }

# UNIFIED AUDIT LOG
if ($ExoConnected) {
    try {
        $auditCfg = Get-AdminAuditLogConfig -ErrorAction Stop
        $auditEn  = $auditCfg.UnifiedAuditLogIngestionEnabled -eq $true
        $stAud    = if ($auditEn) { "Pass" } else { "Fail" }
        Add-Result "Security & Compliance" "Audit Log" "Unified Audit Log Ingestion" $stAud $(if ($auditEn) { "Enabled" } else { "DISABLED" }) $(if (-not $auditEn) { "Enable audit log: <code>Set-AdminAuditLogConfig -UnifiedAuditLogIngestionEnabled `$true</code>" } else { "" }) "Tenant"
    } catch { }
}
#endregion

#region 7. SERVICE HEALTH
Write-Host "[7/7] Service Health..." -ForegroundColor Cyan
try {
    $healthOverviews = Invoke-GraphGet -Uri "https://graph.microsoft.com/v1.0/admin/serviceAnnouncement/healthOverviews"
    $activeIncidents = 0

    if ($healthOverviews) {
        foreach ($svc in $healthOverviews) {
            $stat = $svc.status
            if ($stat -ne "serviceOperational") {
                $activeIncidents++

                $statusType = "Warning"
                $noteMsg    = "Service operating with degraded performance or advisory."

                if ($stat -match "serviceInterruption") {
                    $statusType = "Fail"
                    $noteMsg    = "CRITICAL SERVICE OUTAGE: Total service interruption detected."
                } elseif ($stat -match "investigating|restoringService|extendedRecovery|serviceDegradation") {
                    $statusType = "Warning"
                    $noteMsg    = "Microsoft is actively remediating/investigating service degradation."
                } elseif ($stat -match "serviceRestored|postIncidentReviewPublished") {
                    $statusType = "Info"
                    $noteMsg    = "Service recently restored."
                }

                $rem = "$noteMsg Review details: https://admin.microsoft.com/#/servicehealth"
                Add-Result "Service Health" "M365 Status" $svc.service $statusType $stat $rem $svc.service
            }
        }
    }

    if ($activeIncidents -eq 0) {
        Add-Result "Service Health" "M365 Status" "All Workloads" "Pass" "All Microsoft services fully operational" "" "Microsoft Global"
    }
} catch { }
#endregion

#region SECTION RAG STATUS & TOC GENERATION
$SectionOrder = @(
    "Domain & Email Security",
    "Licenses",
    "Identity & Access",
    "Hybrid & Directory Sync",
    "Messaging & Collaboration",
    "Security & Compliance",
    "Service Health"
)

$SectionRAG = @{}
foreach ($sec in $SectionOrder) {
    $secRows = $Script:Results | Where-Object { $_.Section -eq $sec }
    if     ($secRows | Where-Object { $_.Status -eq "Fail" })    { $SectionRAG[$sec] = "Fail" }
    elseif ($secRows | Where-Object { $_.Status -eq "Warning" }) { $SectionRAG[$sec] = "Warning" }
    else                                                         { $SectionRAG[$sec] = "Pass" }
}

$CountPass  = @($Script:Results | Where-Object { $_.Status -eq "Pass" }).Count
$CountWarn  = @($Script:Results | Where-Object { $_.Status -eq "Warning" }).Count
$CountFail  = @($Script:Results | Where-Object { $_.Status -eq "Fail" }).Count
$ReportDate = Get-Date -Format "dd MMM yyyy HH:mm"
$TotalMins  = [math]::Round(((Get-Date) - $GlobalStart).TotalMinutes, 1)

$tocLinks = @()
foreach ($sec in $SectionOrder) {
    $ragVal = $SectionRAG[$sec]; if (-not $ragVal) { continue }
    $rag    = $ragVal.ToLower()
    $anchor = $sec -replace '[^a-zA-Z0-9]', '_'
    $tocLinks += "<a href='#$anchor' class='toc-link toc-$rag'>$sec</a>"
}
$tocHtml = $tocLinks -join "&nbsp;&nbsp;"
#endregion

#region RESPONSIVE HTML REPORT RENDERING (CENTURY GOTHIC & WATERMARK)
$css = @"
<style>
  :root {
      --brand: #000366;
      --brand-lt: #1a1f8a;
      --pass: #1a7a3c;
      --warn: #b8730a;
      --fail: #b52b27;
      --bg: #eef0f7;
      --surface: #ffffff;
      --border: #d0d4ec;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
      font-family: 'Century Gothic', 'CenturyGothic', 'AppleGothic', 'Tw Cen MT', sans-serif;
      background: var(--bg);
      padding: clamp(15px, 3vw, 30px);
      font-size: 14px;
      color: #1a1a2e;
      position: relative;
  }
  .wrap {
      max-width: 1450px;
      width: 100%;
      margin: auto;
      background: var(--surface);
      padding: clamp(20px, 3.5vw, 44px);
      border-radius: 14px;
      box-shadow: 0 4px 28px rgba(0,3,102,.12);
      position: relative;
      overflow: hidden;
  }

  /* WATERMARK */
  .wrap::before {
      content: "CONFIDENTIAL — $CompanyDisplayName";
      position: fixed;
      top: 50%;
      left: 50%;
      transform: translate(-50%, -50%) rotate(-35deg);
      font-size: clamp(34px, 5.5vw, 68px);
      font-weight: 900;
      color: rgba(0, 3, 102, 0.042);
      white-space: nowrap;
      pointer-events: none;
      z-index: 0;
      letter-spacing: 8px;
      text-transform: uppercase;
      user-select: none;
      font-family: 'Century Gothic', 'CenturyGothic', sans-serif;
  }
  body::before {
      content: "";
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background-image: repeating-linear-gradient(-35deg, transparent, transparent 180px, rgba(0,3,102,0.010) 180px, rgba(0,3,102,0.010) 181px);
      pointer-events: none;
      z-index: 0;
  }
  .wrap > * { position: relative; z-index: 1; }

  /* CONFIDENTIAL RIBBON */
  .conf-ribbon {
      display: block;
      text-align: center;
      background: var(--brand);
      color: #fff;
      font-size: 0.74em;
      font-weight: 700;
      letter-spacing: 3px;
      padding: 6px 0;
      margin-bottom: 16px;
      border-radius: 5px;
      text-transform: uppercase;
  }

  /* HEADER BAND */
  .header-band {
      background: linear-gradient(135deg, var(--brand) 0%, var(--brand-lt) 100%);
      border-radius: 10px;
      padding: 20px 28px;
      margin-bottom: 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
  }
  .company-logo { max-height: 68px; max-width: 190px; object-fit: contain; }
  .header-text { text-align: left; }
  .company-name { font-size: 24px; font-weight: 800; color: #fff; text-transform: uppercase; letter-spacing: 2px; }
  .report-title { font-size: 0.9em; color: rgba(255,255,255,.85); margin-top: 5px; }

  /* SUMMARY BAR */
  .summary {
      background: #f0f2fb;
      border-left: 5px solid var(--brand);
      padding: 16px 24px;
      border-radius: 8px;
      margin: 18px 0;
      text-align: center;
      font-size: 1.08em;
      font-weight: 700;
  }
  .s-pass { color: var(--pass); } .s-warn { color: var(--warn); } .s-fail { color: var(--fail); }

  /* TOC */
  .toc {
      background: #f4f5fb;
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 14px 20px;
      margin: 18px 0;
      line-height: 2.6;
  }
  .toc-title { font-weight: 800; color: var(--brand); margin-bottom: 6px; font-size: 0.9em; }
  .toc-link { text-decoration: none; padding: 4px 12px; border-radius: 5px; font-size: 0.82em; font-weight: 700; margin: 2px; display: inline-block; }
  .toc-pass { color: var(--pass); background: #edfaf3; border: 1px solid #a3d9b6; }
  .toc-warning { color: var(--warn); background: #fef8ec; border: 1px solid #f5d78e; }
  .toc-fail { color: var(--fail); background: #fdf0ef; border: 1px solid #f0b0ad; }

  /* HEADINGS */
  h2 {
      color: var(--brand);
      border-left: 5px solid var(--brand);
      padding: 8px 16px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-top: 38px;
      font-size: 1.08em;
      background: #f0f2fb;
      border-radius: 0 7px 7px 0;
  }
  .rag-badge { display: inline-block; padding: 3px 14px; border-radius: 12px; font-size: 0.72em; font-weight: 800; color: #fff; letter-spacing: 1px; }
  .rag-pass { background: var(--pass); } .rag-warning { background: var(--warn); } .rag-fail { background: var(--fail); }
  .top-link { font-size: 0.75em; color: var(--brand); text-decoration: none; font-weight: 700; }

  /* RESPONSIVE TABLE */
  .table-responsive { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin: 8px 0 22px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9em; min-width: 650px; }
  th { background: var(--brand); color: #fff; padding: 10px 13px; text-align: left; }
  td { padding: 9px 12px; border-bottom: 1px solid #e5e8f0; vertical-align: top; }
  tr:nth-child(even) { background: #f8fafc; }
  .cat-header td { background: var(--brand) !important; color: #fff !important; font-weight: 700; font-size: 0.78em; letter-spacing: 1.5px; text-transform: uppercase; }

  .pass { color: var(--pass); font-weight: 700; }
  .warning { color: var(--warn); font-weight: 700; }
  .fail { color: var(--fail); font-weight: 700; }
  .info { color: var(--brand); font-weight: 700; }

  code { background: #f1f5f9; color: #000366; padding: 2px 6px; border-radius: 4px; font-family: Consolas, monospace; font-size: 12px; border: 1px solid #cbd5e1; word-break: break-word; }
  .rem-box { background: #fefce8; border-left: 3px solid #eab308; padding: 6px 10px; margin-top: 5px; font-size: 12px; color: #713f12; line-height: 1.45; }
  .footer { text-align: center; color: #999; font-size: 0.8em; margin-top: 28px; border-top: 2px solid var(--brand); padding-top: 14px; }

  @media (max-width: 768px) {
      .header-band { flex-direction: column; text-align: center; }
      .header-text { text-align: center; }
      h2 { flex-direction: column; align-items: flex-start; gap: 8px; }
  }
</style>
"@

$htmlTop = @"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>$CompanyDisplayName - M365 Health Check</title>
  $css
</head>
<body id="top">
<div class="wrap">
  <span class="conf-ribbon">&#128274; Confidential - Internal Use Only - $CompanyDisplayName</span>
  <div class="header-band">
    <div class="header-text">
      <div class="company-name">$CompanyDisplayName</div>
      <div class="report-title">&#9729;&#65039; Microsoft 365 &amp; Entra ID - Health Check Report</div>
    </div>
    $LogoHtml
  </div>
  <div class="summary">
    &#128197; $ReportDate &nbsp;&nbsp;|&nbsp;&nbsp;
    <span class="s-pass">&#10003; $CountPass Passed</span> &nbsp;|&nbsp;
    <span class="s-warn">&#9888; $CountWarn Warnings</span> &nbsp;|&nbsp;
    <span class="s-fail">&#10007; $CountFail Failed</span>
  </div>
  <div class="toc">
    <div class="toc-title">&#128269; Jump to Section:</div>
    $tocHtml
  </div>
"@

$htmlBody = ""
foreach ($sec in $SectionOrder) {
    $secRows = $Script:Results | Where-Object { $_.Section -eq $sec }
    if (-not $secRows) { continue }
    $anchor   = $sec -replace '[^a-zA-Z0-9]', '_'
    $ragVal   = $SectionRAG[$sec]; if (-not $ragVal) { $ragVal = "Pass" }
    $ragClass = "rag-$($ragVal.ToLower())"
    $ragLabel = $ragVal.ToUpper()

    $htmlBody += "`n<h2 id='$anchor'><span>$sec <span class='rag-badge $ragClass'>$ragLabel</span></span><a href='#top' class='top-link'>&#11014; Back to Top</a></h2>`n"
    $htmlBody += "<div class='table-responsive'><table>`n<tr><th style='width:22%'>Item</th><th style='width:24%'>Check</th><th style='width:8%'>Status</th><th style='width:18%'>Value</th><th>Remediation & Action Plan</th></tr>`n"

    $cats = $secRows | Select-Object -ExpandProperty Category | Sort-Object -Unique
    foreach ($cat in $cats) {
        $htmlBody += "<tr class='cat-header'><td colspan='5'>&#9656;&nbsp; $cat</td></tr>`n"
        $catRows = $secRows | Where-Object { $_.Category -eq $cat }
        foreach ($row in $catRows) {
            $cls = $row.Status.ToLower()
            $rem = if ($row.Remediation) { "<div class='rem-box'><b>Action Plan:</b> $($row.Remediation)</div>" } else { "None required" }
            $htmlBody += "<tr><td><b>$($row.Item)</b></td><td>$($row.Check)</td><td class='$cls'>$($row.Status)</td><td>$($row.Value)</td><td>$rem</td></tr>`n"
        }
    }
    $htmlBody += "</table></div>`n"
}

$htmlBottom = @"
  <div class="footer">
    &#128274; This report is confidential and intended for authorised <strong>$CompanyDisplayName</strong> IT personnel only.<br/>
    Generated by M365HC_v3.2.ps1 &bull; Completed in $TotalMins minutes &bull; $ReportDate
  </div>
</div>
</body>
</html>
"@

($htmlTop + $htmlBody + $htmlBottom) | Out-File -FilePath $ReportFile -Encoding UTF8 -Force
Write-Host "M365 HTML report successfully rendered: $ReportFile" -ForegroundColor Green
#endregion

#region PDF CONVERSION (WKHTMLTOPDF)
$PdfFile = $ReportFile -replace '\.html$', '.pdf'
try {
    $wkhtmlPath = "C:\Program Files\wkhtmltopdf\bin\wkhtmltopdf.exe"
    if (Test-Path $wkhtmlPath) {
        Write-Host "Rendering PDF report via wkhtmltopdf..." -ForegroundColor Cyan
        $wkArgs = @(
            "--enable-local-file-access",
            "--margin-top", "0",
            "--margin-right", "0",
            "--margin-bottom", "0",
            "--margin-left", "0",
            "--dpi", "300",
            "--image-quality", "95",
            "--disable-smart-shrinking",
            "`"$ReportFile`"",
            "`"$PdfFile`""
        )
        Start-Process -FilePath $wkhtmlPath -ArgumentList $wkArgs -Wait -WindowStyle Hidden -ErrorAction Stop
        if (Test-Path $PdfFile) { Write-Host "PDF report rendered: $PdfFile" -ForegroundColor Green }
    }
} catch { }
#endregion

#region EMAIL NOTIFICATION WITH ACTION PLANS
$topIssues = $Script:Results | Where-Object { $_.Status -in @("Fail", "Warning") }
$issueCardsHtml = ""

if ($topIssues.Count -gt 0) {
    foreach ($issue in ($topIssues | Select-Object -First 8)) {
        $isFail   = $issue.Status -eq "Fail"
        $themeCol = if ($isFail) { "#b52b27" } else { "#b8730a" }
        $bgCol    = if ($isFail) { "#fdf0ef" } else { "#fef8ec" }
        $issueCardsHtml += @"
        <div style="background: $bgCol; border-left: 4px solid $themeCol; padding: 12px; margin-bottom: 12px; border-radius: 4px;">
            <div style="font-weight: 700; color: #1a1a2e;">[$($issue.Status.ToUpper())] $($issue.Section) &ndash; $($issue.Check)</div>
            <div style="color: #334155; margin: 4px 0; font-size: 13px;"><b>Finding:</b> $($issue.Value)</div>
            $(if ($issue.Remediation) { "<div style='color: #000366; font-size: 12.5px; margin-top: 4px;'><b>Action Plan:</b> $($issue.Remediation)</div>" } else { "" })
        </div>
"@
    }
} else {
    $issueCardsHtml = "<p style='color: #1a7a3c; font-weight: bold;'>&#10004; Zero security vulnerabilities or service degradations found in this run.</p>"
}

$emailBody = @"
<div style="font-family: 'Century Gothic', 'CenturyGothic', 'AppleGothic', 'Tw Cen MT', sans-serif; max-width: 680px; color: #1a1a2e;">
    <h2 style="color: #000366; margin-bottom: 6px;">$CompanyDisplayName &ndash; M365 / Entra ID Health Report</h2>
    <p style="color: #64748b; font-size: 14px; margin-top: 0;">Automated run completed on $ReportDate.</p>

    <div style="display: flex; gap: 10px; margin: 15px 0;">
        <span style="background: #edfaf3; color: #1a7a3c; padding: 8px 14px; border-radius: 6px; font-weight: bold;">&#10004; $CountPass Passed</span>
        <span style="background: #fef8ec; color: #7d4e06; padding: 8px 14px; border-radius: 6px; font-weight: bold;">&#9888; $CountWarn Warnings</span>
        <span style="background: #fdf0ef; color: #8b1a17; padding: 8px 14px; border-radius: 6px; font-weight: bold;">&#10006; $CountFail Failed</span>
    </div>

    <h3 style="color: #000366; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin-top: 25px;">Key Remediation Action Items</h3>
    $issueCardsHtml

    <p style="font-size: 13px; color: #64748b; margin-top: 25px;">
        Attached is the complete HTML security report including SPF/DMARC/DKIM analysis, user MFA compliance lists, and quota consumption.
    </p>
</div>
"@

try {
    $freshToken = Get-GraphTokenWithCert -TenantId $TenantId -ClientId $ClientId -Thumbprint $Thumbprint
    $attachments = @(@{
        "@odata.type" = "#microsoft.graph.fileAttachment"
        name          = (Split-Path $ReportFile -Leaf)
        contentType   = "text/html"
        contentBytes  = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($ReportFile))
    })
    if (Test-Path $PdfFile) {
        $attachments += @{
            "@odata.type" = "#microsoft.graph.fileAttachment"
            name          = (Split-Path $PdfFile -Leaf)
            contentType   = "application/pdf"
            contentBytes  = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($PdfFile))
        }
    }

    $mail = @{
        message = @{
            subject      = "[$CompanyDisplayName] M365 & Entra ID Health Audit &bull; $(Get-Date -Format 'dd MMM yyyy')"
            body         = @{ contentType = "HTML"; content = $emailBody }
            toRecipients = @(foreach ($r in $Recipients) { @{ emailAddress = @{ address = $r.Trim() } } })
            attachments  = $attachments
        }
    }

    Invoke-RestMethod -Method POST -Uri "https://graph.microsoft.com/v1.0/users/$Sender/sendMail" `
        -Headers @{ Authorization = "Bearer $freshToken" } `
        -Body ($mail | ConvertTo-Json -Depth 10) -ContentType "application/json"
    Write-Host "M365 report summary successfully emailed." -ForegroundColor Green
} catch {
    Write-Warning "Email dispatch failed: $($_.Exception.Message)"
}
#endregion

if ($ExoConnected -and (Get-Command Disconnect-ExchangeOnline -ErrorAction SilentlyContinue)) {
    Disconnect-ExchangeOnline -Confirm:$false -ErrorAction SilentlyContinue
}

Write-Host "`nM365 Health Check complete. Total time: $TotalMins minutes." -ForegroundColor Cyan
Stop-Transcript