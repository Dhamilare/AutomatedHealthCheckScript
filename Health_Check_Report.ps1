#=====================================================================
#  AHC_v6.1.ps1 – ULTIMATE ENTERPRISE HYBRID HEALTH CHECK v6.1
#
#  Fixes in v6.1:
#    - Fixed blank Domain Admins & Enterprise Admins member names
#      when accounts (like built-in Administrator) lack a DisplayName.
#      Now displays "DisplayName (SamAccountName)" or "SamAccountName".
#    - Fixed pluralization grammar (e.g. "1 member" vs "2 members").
#    - Retained all RAID, Backup (Veeam/Veritas), AD CS, Exchange,
#      responsive layouts, watermarks, TOC, and Century Gothic fonts.
#=====================================================================

param(
    [Parameter(Position = 0)]
    [string]$ReportFile,

    # Display name shown in the report header and email.
    [string]$CompanyDisplayName = "iAmHtosin Enterprise",

    # Logo: accepts a hosted image URL or local file path
    [string]$LogoPath = "C:\Users\iAmHtosin\Desktop\server.webp",

    [switch]$AllDomainControllers,
    [int]$ThrottleLimit = 10
)

#region CREDENTIALS — MACHINE ENVIRONMENT VARIABLES
$TenantId      = [System.Environment]::GetEnvironmentVariable("GRAPH_TENANT_ID",     "Machine")
$ClientId      = [System.Environment]::GetEnvironmentVariable("GRAPH_CLIENT_ID",     "Machine")
$ClientSecret  = [System.Environment]::GetEnvironmentVariable("GRAPH_CLIENT_SECRET", "Machine")
$Sender        = [System.Environment]::GetEnvironmentVariable("GRAPH_SENDER_EMAIL",  "Machine")
$RecipientsRaw = [System.Environment]::GetEnvironmentVariable("GRAPH_RECIPIENTS",    "Machine")
$Recipients    = if ($RecipientsRaw) { $RecipientsRaw -split "," } else { @() }

$missingVars = @()
if (-not $TenantId)     { $missingVars += "GRAPH_TENANT_ID" }
if (-not $ClientId)     { $missingVars += "GRAPH_CLIENT_ID" }
if (-not $ClientSecret) { $missingVars += "GRAPH_CLIENT_SECRET" }
if (-not $Sender)       { $missingVars += "GRAPH_SENDER_EMAIL" }
if (-not $Recipients)   { $missingVars += "GRAPH_RECIPIENTS" }

if ($missingVars.Count -gt 0) {
    Write-Error "FATAL: Missing environment variables:`n  $($missingVars -join "`n  ")`nSet with [System.Environment]::SetEnvironmentVariable(`"NAME`",`"value`",`"Machine`") then reboot/restart session."
    exit 1
}
#endregion

#region INITIALISATION
try {
    $DomainInfo  = Get-ADDomain
    $NetBIOSName = $DomainInfo.NetBIOSName
    Write-Host "Detected NetBIOS name: $NetBIOSName" -ForegroundColor Green
} catch {
    $NetBIOSName = $CompanyDisplayName
    Write-Warning "Could not detect NetBIOS name. Using display name as fallback."
}

Write-Host "Report will display company as: $CompanyDisplayName" -ForegroundColor Cyan

$LogFile = "C:\Health_Check_TaskLog_$(Get-Date -Format 'yyyy-MM-dd').txt"
Start-Transcript -Path $LogFile -Append

if (-not $ReportFile) {
    $ReportFile = "C:\Hybrid_HealthReport_$(Get-Date -Format 'yyyyMMdd_HHmm').html"
}

$GlobalStart = Get-Date
Import-Module ActiveDirectory -ErrorAction SilentlyContinue

# Logo Handling
$LogoHtml = ""
if ($LogoPath) {
    if ($LogoPath -match "^https?://") {
        $LogoHtml = "<img src='$LogoPath' alt='$CompanyDisplayName' class='company-logo' />"
        Write-Host "Logo: using hosted URL." -ForegroundColor Cyan
    } elseif (Test-Path $LogoPath -ErrorAction SilentlyContinue) {
        try {
            $ext      = [System.IO.Path]::GetExtension($LogoPath).TrimStart(".").ToLower()
            $mimeMap  = @{ png = "image/png"; jpg = "image/jpeg"; jpeg = "image/jpeg";
                           gif = "image/gif"; svg = "image/svg+xml"; webp = "image/webp" }
            $mime     = if ($mimeMap[$ext]) { $mimeMap[$ext] } else { "image/png" }
            $b64Logo  = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($LogoPath))
            $LogoHtml = "<img src='data:$mime;base64,$b64Logo' alt='$CompanyDisplayName' class='company-logo' />"
            Write-Host "Logo: embedded as base64 from $LogoPath" -ForegroundColor Cyan
        } catch {
            Write-Warning "Could not read logo file at $LogoPath — logo will be omitted."
        }
    } else {
        Write-Warning "Logo path not found: $LogoPath — logo will be omitted."
    }
}
#endregion

#region SERVER DISCOVERY
Write-Host "`nQuerying AD for Domain Controllers..." -ForegroundColor Cyan
$DCs = Get-ADDomainController -Filter * |
    Select-Object -ExpandProperty HostName | Sort-Object

Write-Host "Querying AD for all Windows Server machines..." -ForegroundColor Cyan
$AllSrvs = Get-ADComputer -Filter 'OperatingSystem -like "*Server*"' -Properties DNSHostName |
    Select-Object -ExpandProperty DNSHostName

if (-not $AllSrvs) {
    Write-Warning "No Server OS computers found — falling back to all AD computers."
    $AllSrvs = Get-ADComputer -Filter * -Properties DNSHostName |
        Select-Object -ExpandProperty DNSHostName
}

$Servers = $AllSrvs | Where-Object { $_ } | Sort-Object -Unique

if (-not $Servers -or $Servers.Count -eq 0) {
    Write-Error "CRITICAL: AD query returned zero results."
    Stop-Transcript; exit 1
}

Write-Host "Discovered $($Servers.Count) server(s). Beginning health checks...`n" -ForegroundColor Cyan
#endregion

#region SECTION ORDER
$SectionOrder = @(
    "Connectivity",
    "Performance",
    "Maintenance & Reboots",
    "RAID & Physical Storage",
    "Services",
    "Directory & Replication",
    "LDAP Ports",
    "File Services",
    "Backup Health (Veeam / Veritas)",
    "Active Directory Certificate Services (AD CS)",
    "Certificates",
    "Azure AD Connect",
    "Exchange Health",
    "Patching & Uptime",
    "Event Logs"
)
#endregion

#region PER-SERVER CHECK FUNCTION
function Invoke-ServerCheck {
    param(
        [string]   $Server,
        [string[]] $DomainControllers
    )

    $r    = [System.Collections.Generic.List[PSCustomObject]]::new()
    $isDC = $DomainControllers -contains $Server

    function Add-R {
        param($Computer, $Section, $Check, $Status, $Value, $Note = "", $Remediation = "")
        $r.Add([pscustomobject]@{
            Computer    = $Computer
            Section     = $Section
            Check       = $Check
            Status      = $Status
            Value       = $Value
            Note        = $Note
            Remediation = $Remediation
        })
    }

    # 1. CONNECTIVITY
    if (-not (Test-Connection -ComputerName $Server -Count 2 -Quiet -ErrorAction SilentlyContinue)) {
        Add-R $Server "Connectivity" "Ping" "Fail" "Unreachable" `
              "Server did not respond to ICMP ping — host offline or ICMP blocked." `
              "1. Check VM state in Hypervisor/Azure.<br/>2. Verify network interface/VLAN connectivity.<br/>3. Test port: <code>Test-NetConnection -ComputerName $Server -Port 3389</code>"
        return $r
    }
    Add-R $Server "Connectivity" "Ping" "Pass" "Reachable"

    $winrmOpen = Test-NetConnection -ComputerName $Server -Port 5985 -InformationLevel Quiet -WarningAction SilentlyContinue
    $stWinRM   = if ($winrmOpen) { "Pass" } else { "Fail" }
    $valWinRM  = if ($winrmOpen) { "Open" } else { "Closed" }
    $remWinRM  = if (-not $winrmOpen) { "WinRM port 5985 is closed. Run on ${Server}: <code>winrm quickconfig</code> or check Windows Firewall GPO." } else { "" }
    Add-R $Server "Connectivity" "WinRM (5985)" $stWinRM $valWinRM "" $remWinRM

    if (-not $winrmOpen) {
        Add-R $Server "Connectivity" "Remote Checks" "Fail" "All skipped" `
              "WinRM port 5985 is closed. Enable WinRM via GPO or run: winrm quickconfig" `
              "Configure WinRM via GPO: <em>Computer Config > Policies > Admin Templates > Windows Components > Windows Remote Management</em>."
        return $r
    }

    # 2. PERFORMANCE
    try {
        $cpu = [math]::Round(((Get-CimInstance Win32_Processor -ComputerName $Server -ErrorAction Stop | Measure-Object -Property LoadPercentage -Average).Average), 1)
        $st  = if ($cpu -lt 80) { "Pass" } elseif ($cpu -lt 90) { "Warning" } else { "Fail" }
        $rem = if ($st -ne "Pass") { "Identify high CPU processes: <code>Get-Process -ComputerName $Server | Sort-Object CPU -Descending | Select-Object -First 10</code>" } else { "" }
        Add-R $Server "Performance" "CPU Utilization" $st "$cpu%" "" $rem
    } catch {
        Add-R $Server "Performance" "CPU Utilization" "Fail" "N/A" "Query failed: $($_.Exception.Message)" "Verify WMI/CIM permissions on host."
    }

    try {
        $os  = Get-CimInstance Win32_OperatingSystem -ComputerName $Server -ErrorAction Stop
        $mem = [math]::Round(100 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100), 1)
        $st  = if ($mem -lt 85) { "Pass" } elseif ($mem -lt 95) { "Warning" } else { "Fail" }
        $rem = if ($st -ne "Pass") { "Investigate high memory processes: <code>Get-Process -ComputerName $Server | Sort-Object WorkingSet64 -Descending | Select-Object -First 10</code>" } else { "" }
        Add-R $Server "Performance" "Memory Utilization" $st "$mem% used" "" $rem
    } catch {
        Add-R $Server "Performance" "Memory Utilization" "Fail" "N/A" "Query failed: $($_.Exception.Message)"
    }

    try {
        $disks = Get-CimInstance Win32_LogicalDisk -ComputerName $Server -Filter "DriveType=3" -ErrorAction Stop
        if ($disks) {
            foreach ($d in $disks) {
                $totalGB = [math]::Round($d.Size / 1GB, 2)
                $freeGB  = [math]::Round($d.FreeSpace / 1GB, 2)
                $freePct = [math]::Round(($d.FreeSpace / $d.Size) * 100, 1)
                $st      = if ($freePct -gt 20) { "Pass" } elseif ($freePct -gt 10) { "Warning" } else { "Fail" }
                $rem     = if ($st -ne "Pass") { "Clear temp files or expand disk: <code>Remove-Item -Path '\\$Server\$($d.DeviceID -replace ':', '$')\Windows\Temp\*' -Recurse -Force -ErrorAction SilentlyContinue</code>" } else { "" }
                Add-R $Server "Performance" "Disk $($d.DeviceID)" $st "$freeGB GB free of $totalGB GB ($freePct%)" "" $rem
            }
        }
    } catch {
        Add-R $Server "Performance" "Disk Check" "Fail" "N/A" "Query failed: $($_.Exception.Message)"
    }

    # 3. MAINTENANCE & PENDING REBOOTS
    try {
        $rebootPending = Invoke-Command -ComputerName $Server -ErrorAction SilentlyContinue -ScriptBlock {
            $cbs = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"
            $wu  = Test-Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"
            $pfr = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
            return ($cbs -or $wu -or ($null -ne $pfr))
        }
        $stReboot  = if ($rebootPending) { "Warning" } else { "Pass" }
        $valReboot = if ($rebootPending) { "Pending Reboot Required" } else { "No Reboot Pending" }
        $remReboot = if ($rebootPending) { "Reboot server during scheduled maintenance window: <code>Restart-Computer -ComputerName $Server -Wait -For PowerShell</code>" } else { "" }
        Add-R $Server "Maintenance & Reboots" "Pending Reboot State" $stReboot $valReboot "Checks CBS, Windows Update, and Session Manager" $remReboot
    } catch { }

    # 4. RAID & PHYSICAL STORAGE
    try {
        $physicalDrives = Get-CimInstance Win32_DiskDrive -ComputerName $Server -ErrorAction SilentlyContinue
        $smartFailures  = Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ComputerName $Server -ErrorAction SilentlyContinue

        if ($physicalDrives) {
            foreach ($drive in $physicalDrives) {
                $status       = $drive.Status
                $isSmartAlert = $false
                if ($smartFailures) {
                    $matchedSmart = $smartFailures | Where-Object { $drive.DeviceID -match [regex]::Escape($_.InstanceName.Split("_")[0]) }
                    if ($matchedSmart -and $matchedSmart.PredictFailure -eq $true) { $isSmartAlert = $true }
                }

                $stDisk  = "Pass"
                $remDisk = ""
                if ($status -notin @("OK", "Valid") -or $isSmartAlert) {
                    $stDisk  = "Fail"
                    $remDisk = "Replace failing drive immediately! S.M.A.R.T. predictive failure or degraded disk status detected on $($drive.DeviceID) ($($drive.Model))."
                }

                $valDisk = "Status: $status | Model: $($drive.Model)"
                if ($isSmartAlert) { $valDisk += " | PREDICTIVE FAILURE DETECTED" }
                Add-R $Server "RAID & Physical Storage" "Drive: $($drive.DeviceID)" $stDisk $valDisk "Interface: $($drive.InterfaceType) | Size: $([math]::Round($drive.Size / 1GB, 1)) GB" $remDisk
            }
        }

        # Check Windows Storage Spaces / Storage Pools
        $storagePools = Invoke-Command -ComputerName $Server -ErrorAction SilentlyContinue -ScriptBlock {
            Get-StoragePool -ErrorAction SilentlyContinue | Where-Object { -not $_.IsPrimordial }
        }
        if ($storagePools) {
            foreach ($pool in $storagePools) {
                $stPool  = if ($pool.HealthStatus -eq "Healthy") { "Pass" } elseif ($pool.HealthStatus -eq "Warning") { "Warning" } else { "Fail" }
                $remPool = if ($stPool -ne "Pass") { "Investigate storage pool: <code>Get-StoragePool -FriendlyName '$($pool.FriendlyName)' | Get-PhysicalDisk</code>" } else { "" }
                Add-R $Server "RAID & Physical Storage" "Storage Pool: $($pool.FriendlyName)" $stPool "Health: $($pool.HealthStatus) | Operational: $($pool.OperationalStatus)" "Provisioned Space: $([math]::Round($pool.AllocatedSize / 1GB, 1)) GB" $remPool
            }

            $vDisks = Invoke-Command -ComputerName $Server -ErrorAction SilentlyContinue -ScriptBlock { Get-VirtualDisk -ErrorAction SilentlyContinue }
            if ($vDisks) {
                foreach ($vd in $vDisks) {
                    $stVd  = if ($vd.HealthStatus -eq "Healthy") { "Pass" } elseif ($vd.HealthStatus -eq "Warning") { "Warning" } else { "Fail" }
                    $remVd = if ($stVd -ne "Pass") { "Virtual disk degraded or rebuilding. Repair volume: <code>Repair-VirtualDisk -FriendlyName '$($vd.FriendlyName)'</code>" } else { "" }
                    Add-R $Server "RAID & Physical Storage" "Virtual Array: $($vd.FriendlyName)" $stVd "Health: $($vd.HealthStatus) | Operational: $($vd.OperationalStatus)" "Resiliency: $($vd.ResiliencySettingName)" $remVd
                }
            }
        }
    } catch { }

    # 5. DC ONLY — SERVICES
    if ($isDC) {
        foreach ($svcName in @("DNS", "NTDS", "NetLogon")) {
            try {
                $svc = Get-Service -Name $svcName -ComputerName $Server -ErrorAction Stop
                $st  = if ($svc.Status -eq "Running") { "Pass" } else { "Fail" }
                $rem = if ($st -ne "Pass") { "Service stopped. Attempt restart: <code>Start-Service -InputObject (Get-Service -Name $svcName -ComputerName $Server)</code>" } else { "" }
                Add-R $Server "Services" "$svcName Service" $st $svc.Status "" $rem
            } catch {
                Add-R $Server "Services" "$svcName Service" "Fail" "Not found" "Service may not be installed on this DC." "Verify DC role installation."
            }
        }
    }

    # 6. DC ONLY — DIRECTORY & REPLICATION
    if ($isDC) {
        foreach ($shareName in @("SYSVOL", "NETLOGON")) {
            $ok   = Test-Path "\\$Server\$shareName" -ErrorAction SilentlyContinue
            $st   = if ($ok) { "Pass" } else { "Fail" }
            $val  = if ($ok) { "Accessible" } else { "Missing" }
            $rem  = if (-not $ok) { "Verify DFSR service state and check SysvolReady registry flag under Netlogon. Run: <code>repadmin /syncall /AdeP</code>" } else { "" }
            Add-R $Server "Directory & Replication" "$shareName Share" $st $val "" $rem
        }

        # DCDIAG Suite
        $dcdiagTests = @("Advertising", "Replications", "KnowsOfRoleHolders", "FSMOCheck", "Services")
        try {
            $out = Invoke-Command -ComputerName $Server -ErrorAction Stop -ScriptBlock {
                dcdiag /test:Advertising /test:Replications /test:KnowsOfRoleHolders /test:FSMOCheck /test:Services
            }
            foreach ($t in $dcdiagTests) {
                $matchLine = ($out | Select-String -Pattern $t | Select-Object -Last 1)
                $lineText  = if ($matchLine) { $matchLine.ToString() } else { "" }
                if ($lineText -match "passed") {
                    Add-R $Server "Directory & Replication" "DCDIAG: $t" "Pass" "OK"
                } elseif ($lineText -match "failed") {
                    Add-R $Server "Directory & Replication" "DCDIAG: $t" "Fail" "Test failed" "Run full verbose diagnostics on DC: <code>dcdiag /test:$t /v</code>"
                } else {
                    Add-R $Server "Directory & Replication" "DCDIAG: $t" "Warning" "Result unclear" "Run manually on DC: <code>dcdiag /test:$t</code>"
                }
            }
        } catch {
            Add-R $Server "Directory & Replication" "DCDIAG Tests" "Fail" "Execution error" $_.Exception.Message
        }

        # Time Synchronization
        try {
            $w32tm = Invoke-Command -ComputerName $Server -ErrorAction Stop -ScriptBlock { w32tm /query /status }
            if ($w32tm) {
                $srcLine  = ($w32tm | Select-String "^Source:")  | Select-Object -Last 1
                $strtLine = ($w32tm | Select-String "^Stratum:") | Select-Object -Last 1
                $source   = if ($srcLine)  { $srcLine.ToString().Split(":", 2)[1].Trim()  } else { "Unknown" }
                $stratum  = if ($strtLine) { $strtLine.ToString().Split(":", 2)[1].Trim() } else { "Unknown" }
                $ok       = ($source -notmatch "Local CMOS Clock") -and ($source -ne "Free-running System Clock") -and ($stratum -notin @("0", "Unknown"))
                $rem      = if (-not $ok) { "Resync time from domain hierarchy: <code>w32tm /config /syncfromflags:DOMHIER /update; w32tm /resync /rediscover</code>" } else { "" }
                Add-R $Server "Directory & Replication" "Time Sync" $(if ($ok) { "Pass" } else { "Warning" }) "Source: $source | Stratum: $stratum" "" $rem
            }
        } catch {
            Add-R $Server "Directory & Replication" "Time Sync" "Fail" "Query failed" $_.Exception.Message
        }

        # Last Group Policy application (Event 8004)
        try {
            $gpEvent = Get-WinEvent -ComputerName $Server -MaxEvents 1 -ErrorAction SilentlyContinue `
                           -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; ID = 8004 }
            if ($gpEvent) {
                $ts  = (Get-Date) - $gpEvent.TimeCreated
                $val = "{0}d {1}h {2}m ago" -f $ts.Days, $ts.Hours, $ts.Minutes
                $st  = if ($ts.TotalDays -le 1) { "Pass" } else { "Warning" }
                $rem = if ($st -ne "Pass") { "Force policy update: <code>gpupdate /force</code> and review Event Viewer under GroupPolicy/Operational." } else { "" }
                Add-R $Server "Directory & Replication" "Last GP Update" $st $val "" $rem
            } else {
                Add-R $Server "Directory & Replication" "Last GP Update" "Warning" "No GP events found" "Run: <code>gpupdate /force</code>"
            }
        } catch {
            Add-R $Server "Directory & Replication" "Last GP Update" "Fail" "Query failed" $_.Exception.Message
        }
    }

    # 7. DC ONLY — LDAP PORTS
    if ($isDC) {
        $ldap389 = Test-NetConnection -ComputerName $Server -Port 389 -InformationLevel Quiet -WarningAction SilentlyContinue
        $st389   = if ($ldap389) { "Pass" } else { "Fail" }
        $val389  = if ($ldap389) { "Open" } else { "Closed" }
        $rem389  = if (-not $ldap389) { "Verify NTDS service state and check Windows Firewall for TCP port 389." } else { "" }
        Add-R $Server "LDAP Ports" "LDAP (389)" $st389 $val389 "" $rem389

        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $ok  = $tcp.ConnectAsync($Server, 636).Wait(1500)
            $tcp.Close()
            $st636  = if ($ok) { "Pass" } else { "Fail" }
            $val636 = if ($ok) { "Open" } else { "Closed" }
            $rem636 = if (-not $ok) { "Bind valid Server Authentication certificate to DC Local Machine Personal Store for LDAPS." } else { "" }
            Add-R $Server "LDAP Ports" "LDAPS (636)" $st636 $val636 "" $rem636
        } catch {
            Add-R $Server "LDAP Ports" "LDAPS (636)" "Fail" "Connection error" $_.Exception.Message
        }
    }

    # 8. FILE SERVER ONLY — FILE SERVICES (WITH IPC$ FIX & DFS)
    $isExchange = $false
    try {
        $exchDetect = Get-Service -ComputerName $Server -Name MSExchangeServiceHost -ErrorAction SilentlyContinue
        if ($exchDetect) { $isExchange = $true }
    } catch { }

    if (-not $isDC -and -not $isExchange) {
        try {
            $fsSvc = Get-Service -Name "LanmanServer" -ComputerName $Server -ErrorAction Stop
            $st    = if ($fsSvc.Status -eq "Running") { "Pass" } else { "Fail" }
            $rem   = if ($st -ne "Pass") { "Start Server service: <code>Start-Service LanmanServer</code> on $Server" } else { "" }
            Add-R $Server "File Services" "LanmanServer Service" $st $fsSvc.Status "" $rem

            if ($fsSvc.Status -eq "Running") {
                try {
                    $shares = Get-CimInstance Win32_Share -ComputerName $Server -Filter "Type = 0" -ErrorAction Stop |
                              Where-Object { $_.Name -notmatch '^(IPC\$|ADMIN\$|PRINT\$)$' }

                    if ($shares) {
                        foreach ($share in $shares) {
                            $path = "\\$Server\$($share.Name)"
                            $ok   = Test-Path $path -ErrorAction SilentlyContinue
                            $stSh = if ($ok) { "Pass" } else { "Fail" }
                            $valSh= if ($ok) { "Accessible" } else { "Not Accessible" }
                            $remSh= if (-not $ok) { "Verify folder path <code>$($share.Path)</code> and share/NTFS security permissions on $Server" } else { "" }
                            Add-R $Server "File Services" "Share: $($share.Name)" $stSh $valSh "Local Path: $($share.Path)" $remSh
                        }
                    } else {
                        Add-R $Server "File Services" "Disk Shares" "Info" "No custom disk shares found" "Server serves application/compute workloads."
                    }
                } catch {
                    Add-R $Server "File Services" "Shares" "Fail" "Query failed" $_.Exception.Message
                }

                # DFS Namespace roots
                try {
                    $dfsRoots = Get-DfsnRoot -ComputerName $Server -ErrorAction SilentlyContinue
                    if ($dfsRoots) {
                        foreach ($root in $dfsRoots) {
                            Add-R $Server "File Services" "DFS Root: $($root.Path)" "Info" "State: $($root.State)"
                        }
                    } else {
                        Add-R $Server "File Services" "DFS" "Info" "No DFS roots hosted on this server"
                    }
                } catch { }
            }
        } catch {
            Add-R $Server "File Services" "LanmanServer Service" "Info" "Not detected" "This server is not configured as a file server."
        }
    }

    # 9. BACKUP HEALTH (VEEAM & VERITAS DETECTION)
    try {
        $veeamSvcs = Get-Service -ComputerName $Server -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^Veeam" }
        if ($veeamSvcs) {
            $veeamStopped = @($veeamSvcs | Where-Object { $_.Status -ne "Running" -and $_.StartType -eq "Automatic" })
            $stVeeam  = if ($veeamStopped.Count -eq 0) { "Pass" } else { "Fail" }
            $remVeeam = if ($stVeeam -ne "Pass") { "Start Veeam services: <code>Get-Service Veeam* | Where-Object {`$_.StartType -eq 'Automatic'} | Start-Service</code>" } else { "" }
            Add-R $Server "Backup Health (Veeam / Veritas)" "Veeam Services ($($veeamSvcs.Count))" $stVeeam "$($veeamSvcs.Count - $veeamStopped.Count) of $($veeamSvcs.Count) Running" "Engine: Veeam Backup & Replication" $remVeeam

            $veeamEvents = Get-WinEvent -ComputerName $Server -MaxEvents 10 -ErrorAction SilentlyContinue -FilterHashtable @{
                LogName   = 'Veeam Backup'
                Level     = 1, 2
                StartTime = (Get-Date).AddDays(-1)
            }
            if ($veeamEvents) {
                Add-R $Server "Backup Health (Veeam / Veritas)" "Veeam Recent Jobs" "Fail" "$($veeamEvents.Count) error(s) in last 24h" "Review Veeam console for failed backup jobs." "Open Veeam Console and restart failed jobs."
            } else {
                Add-R $Server "Backup Health (Veeam / Veritas)" "Veeam Recent Jobs" "Pass" "No job errors recorded (last 24h)" "Veeam Backup logs healthy."
            }
        }

        $veritasSvcs = Get-Service -ComputerName $Server -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "^(BackupExec|NetBackup|bpcd|vnetd)" }
        if ($veritasSvcs) {
            $veritasStopped = @($veritasSvcs | Where-Object { $_.Status -ne "Running" -and $_.StartType -eq "Automatic" })
            $stVeritas  = if ($veritasStopped.Count -eq 0) { "Pass" } else { "Fail" }
            $remVeritas = if ($stVeritas -ne "Pass") { "Start Veritas services: <code>Get-Service BackupExec* | Start-Service</code>" } else { "" }
            Add-R $Server "Backup Health (Veeam / Veritas)" "Veritas Services ($($veritasSvcs.Count))" $stVeritas "$($veritasSvcs.Count - $veritasStopped.Count) of $($veritasSvcs.Count) Running" "Engine: Veritas Backup Platform" $remVeritas

            $veritasLogs = Get-WinEvent -ComputerName $Server -MaxEvents 10 -ErrorAction SilentlyContinue -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = '*Backup Exec*','*NetBackup*'
                Level        = 1, 2
                StartTime    = (Get-Date).AddDays(-1)
            }
            if ($veritasLogs) {
                Add-R $Server "Backup Health (Veeam / Veritas)" "Veritas Recent Jobs" "Fail" "$($veritasLogs.Count) error(s) in last 24h" "Errors recorded in Backup Exec / NetBackup." "Review Backup Exec alerts and job logs."
            } else {
                Add-R $Server "Backup Health (Veeam / Veritas)" "Veritas Recent Jobs" "Pass" "No backup engine errors (last 24h)"
            }
        }
    } catch { }

    # 10. AD CERTIFICATE SERVICES (AD CS)
    try {
        $certSvc = Get-Service -ComputerName $Server -Name CertSvc -ErrorAction SilentlyContinue
        if ($certSvc) {
            $stCA  = if ($certSvc.Status -eq "Running") { "Pass" } else { "Fail" }
            $remCA = if ($stCA -ne "Pass") { "Start Active Directory Certificate Services: <code>Start-Service CertSvc</code>" } else { "" }
            Add-R $Server "Active Directory Certificate Services (AD CS)" "CertSvc Service" $stCA $certSvc.Status "Host is an Active Directory Certification Authority" $remCA

            $caCerts = Invoke-Command -ComputerName $Server -ErrorAction SilentlyContinue -ScriptBlock {
                Get-ChildItem -Path Cert:\LocalMachine\My | Where-Object { $_.Extensions.EnhancedKeyUsages.ObjectId -contains "1.3.6.1.4.1.311.20.2" -or $_.Subject -match "CN=" }
            }
            if ($caCerts) {
                foreach ($cac in $caCerts) {
                    $days = [math]::Round(($cac.NotAfter - (Get-Date)).TotalDays, 0)
                    $stCac  = if ($days -le 0) { "Fail" } elseif ($days -le 30) { "Fail" } elseif ($days -le 90) { "Warning" } else { "Pass" }
                    $remCac = if ($stCac -ne "Pass") { "Renew CA Certificate using Certification Authority MMC or: <code>certutil -renewCert</code>" } else { "" }
                    Add-R $Server "Active Directory Certificate Services (AD CS)" "CA Cert: $($cac.Subject.Split(',')[0])" $stCac "Expires: $($cac.NotAfter.ToString('yyyy-MM-dd')) ($days days)" "Thumbprint: $($cac.Thumbprint.Substring(0,12))..." $remCac
                }
            }

            $caEvents = Get-WinEvent -ComputerName $Server -MaxEvents 5 -ErrorAction SilentlyContinue -FilterHashtable @{
                LogName      = 'Application'
                ProviderName = 'Microsoft-Windows-CertificationAuthority'
                Level        = 1, 2
                StartTime    = (Get-Date).AddDays(-7)
            }
            if ($caEvents) {
                Add-R $Server "Active Directory Certificate Services (AD CS)" "CA Event Log" "Warning" "$($caEvents.Count) error(s) in last 7 days" "Check Certification Authority events for CRL or template errors." "Run: <code>certutil -crl</code>"
            } else {
                Add-R $Server "Active Directory Certificate Services (AD CS)" "CA Event Log" "Pass" "No critical CA errors in last 7 days"
            }
        }
    } catch { }

    # 11. LOCAL HOST CERTIFICATES (<30 DAYS EXPIRY)
    try {
        $expiringCerts = Invoke-Command -ComputerName $Server -ErrorAction SilentlyContinue -ScriptBlock {
            Get-ChildItem -Path Cert:\LocalMachine\My -Recurse | Where-Object {
                $_.NotAfter -and $_.NotAfter -lt (Get-Date).AddDays(30)
            } | Select-Object -Property Subject, Thumbprint, NotAfter
        }
        if ($expiringCerts) {
            foreach ($cert in $expiringCerts) {
                $days = [math]::Round(($cert.NotAfter - (Get-Date)).TotalDays, 0)
                $st   = if ($days -le 0) { "Fail" } else { "Warning" }
                $val  = if ($days -le 0) { "EXPIRED ($($cert.NotAfter.ToString('yyyy-MM-dd')))" } else { "Expires in $days days ($($cert.NotAfter.ToString('yyyy-MM-dd')))" }
                Add-R $Server "Certificates" "Cert: $($cert.Thumbprint.Substring(0,10))..." $st $val "Subject: $($cert.Subject)" "Renew certificate before expiration to avoid service interruption."
            }
        } else {
            Add-R $Server "Certificates" "Local Machine Certificates" "Pass" "All host certificates valid (>30 days)"
        }
    } catch { }

    # 12. AZURE AD CONNECT
    try {
        $adSync = Get-Service -ComputerName $Server -Name ADSync -ErrorAction SilentlyContinue
        if ($adSync) {
            $st = if ($adSync.Status -eq "Running") { "Pass" } else { "Fail" }
            $rem = if ($st -ne "Pass") { "Start Entra Connect service: <code>Start-Service ADSync</code> and check Azure AD Connect Health console." } else { "" }
            Add-R $Server "Azure AD Connect" "ADSync Service" $st $adSync.Status "Microsoft Entra Connect Engine" $rem
        }
    } catch { }

    # 13. EXCHANGE WORKLOADS
    if ($isExchange) {
        Write-Host "Exchange detected on $Server — inspecting Exchange workloads..." -ForegroundColor Magenta
        $exchServices = @("MSExchangeServiceHost","MSExchangeTransport","MSExchangeFrontEndTransport","MSExchangeIS","MSExchangeADTopology","W3Svc")
        foreach ($svcName in $exchServices) {
            try {
                $svc = Get-Service -Name $svcName -ComputerName $Server -ErrorAction Stop
                $st  = if ($svc.Status -eq "Running") { "Pass" } else { "Fail" }
                $rem = if ($st -ne "Pass") { "Restart Exchange service: <code>Start-Service $svcName</code> on $Server" } else { "" }
                Add-R $Server "Exchange Health" "Service: $svcName" $st $svc.Status "" $rem
            } catch {
                Add-R $Server "Exchange Health" "Service: $svcName" "Warning" "Not found" "Role dependent."
            }
        }

        $exchSession = $null
        try {
            $exchSession = New-PSSession -ConfigurationName Microsoft.Exchange -ConnectionUri "http://$Server/PowerShell/" -Authentication Kerberos -ErrorAction Stop
            $null = Import-PSSession $exchSession -CommandName Get-ExchangeServer,Get-MailboxDatabase,Get-Queue,Get-DatabaseAvailabilityGroup,Get-MailboxDatabaseCopyStatus,Get-ExchangeCertificate -DisableNameChecking -AllowClobber -ErrorAction Stop

            try {
                $srvObj = Get-ExchangeServer $Server -ErrorAction Stop
                Add-R $Server "Exchange Health" "Exchange Build" "Info" $srvObj.AdminDisplayVersion.ToString()
            } catch { }

            try {
                $dbs = Get-MailboxDatabase -Status -ErrorAction Stop
                if ($dbs) {
                    foreach ($db in $dbs) {
                        $mounted = $db.Mounted -eq $true
                        $st      = if ($mounted) { "Pass" } else { "Fail" }
                        $size    = if ($db.DatabaseSize) { $db.DatabaseSize.ToString() } else { "Unknown" }
                        $rem     = if (-not $mounted) { "Database dismounted! Users cannot access mailboxes. Mount immediately: <code>Mount-Database '$($db.Name)'</code>" } else { "" }
                        Add-R $Server "Exchange Health" "DB: $($db.Name)" $st $(if ($mounted) { "Mounted | Size: $size | Server: $($db.Server)" } else { "NOT MOUNTED | Size: $size" }) "" $rem
                    }
                }
            } catch { }

            try {
                $queues = Get-Queue -ErrorAction Stop
                if ($queues) {
                    foreach ($q in $queues) {
                        $qFail = ($q.MessageCount -gt 100) -or ($q.Status -eq "Retry")
                        $st    = if ($qFail) { "Fail" } elseif ($q.MessageCount -gt 20) { "Warning" } else { "Pass" }
                        $rem   = if ($st -ne "Pass") { "Investigate queue backlog: <code>Get-Queue -Identity '$($q.Identity)' | Get-Message</code>" } else { "" }
                        Add-R $Server "Exchange Health" "Queue: $($q.Identity)" $st "$($q.MessageCount) messages | Status: $($q.Status) | NextHop: $($q.NextHopDomain)" "" $rem
                    }
                }
            } catch { }

            try {
                $dag = Get-DatabaseAvailabilityGroup -ErrorAction SilentlyContinue | Where-Object { $_.Servers -match ($Server -split "\.")[0] }
                if ($dag) {
                    $dagMembers = ($dag.Servers | ForEach-Object { $_.Name }) -join ", "
                    Add-R $Server "Exchange Health" "DAG" "Info" $dag.Name "Members: $dagMembers"

                    $copies = Get-MailboxDatabaseCopyStatus -ErrorAction SilentlyContinue
                    if ($copies) {
                        foreach ($copy in $copies) {
                            $healthy = $copy.Status -in @("Healthy", "Mounted")
                            $qWarn   = ($copy.CopyQueueLength -gt 10) -or ($copy.ReplayQueueLength -gt 10)
                            $st      = if ($healthy -and -not $qWarn) { "Pass" } elseif ($healthy -and $qWarn) { "Warning" } else { "Fail" }
                            $rem     = if ($st -ne "Pass") { "Resynchronize database copy: <code>Update-MailboxDatabaseCopy -Identity '$($copy.Name)' -DeleteExistingFiles</code>" } else { "" }
                            Add-R $Server "Exchange Health" "DB Copy: $($copy.Name)" $st "Status: $($copy.Status) | CopyQueue: $($copy.CopyQueueLength) | ReplayQueue: $($copy.ReplayQueueLength)" "" $rem
                        }
                    }
                }
            } catch { }

            try {
                $certs = Get-ExchangeCertificate -ErrorAction Stop
                if ($certs) {
                    foreach ($cert in $certs) {
                        $daysLeft   = [math]::Round(($cert.NotAfter - (Get-Date)).TotalDays, 0)
                        $st         = if ($daysLeft -gt 60) { "Pass" } elseif ($daysLeft -gt 14) { "Warning" } else { "Fail" }
                        $thumbShort = $cert.Thumbprint.Substring(0, [Math]::Min(12, $cert.Thumbprint.Length)) + "..."
                        $rem        = if ($st -ne "Pass") { "Renew certificate before expiration: <code>Get-ExchangeCertificate -Thumbprint $($cert.Thumbprint) | New-ExchangeCertificate</code>" } else { "" }
                        Add-R $Server "Exchange Health" "Cert: $thumbShort" $st "Expires: $($cert.NotAfter.ToString('yyyy-MM-dd')) ($daysLeft days) | Services: $($cert.Services)" "Subject: $($cert.Subject)" $rem
                    }
                }
            } catch { }
        } catch {
            Add-R $Server "Exchange Health" "Exchange Connection" "Fail" "Endpoint unreachable" "Could not connect to Exchange PowerShell endpoint: $($_.Exception.Message)" "Verify IIS and MSExchangePowerShellAppPool."
        } finally {
            if ($exchSession) { Remove-PSSession $exchSession -ErrorAction SilentlyContinue }
        }
    }

    # 14. PATCHING & UPTIME
    try {
        $patch = Get-CimInstance Win32_QuickFixEngineering -ComputerName $Server -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 1
        if ($patch -and $patch.InstalledOn) {
            $ageHrs = [math]::Round(((Get-Date) - $patch.InstalledOn).TotalHours, 1)
            $st     = if ($ageHrs -lt 720) { "Pass" } else { "Warning" }
            $rem    = if ($st -ne "Pass") { "Install latest updates: <code>Install-WindowsUpdate -AcceptAll -AutoReboot</code>" } else { "" }
            Add-R $Server "Patching & Uptime" "Last Patch" $st "$($patch.HotFixID) — installed $($patch.InstalledOn.ToString('yyyy-MM-dd')) ($ageHrs hrs ago)" "" $rem
        } else {
            Add-R $Server "Patching & Uptime" "Last Patch" "Warning" "Date unavailable" "Win32_QuickFixEngineering returned no date." "Check Windows Update history."
        }
    } catch {
        Add-R $Server "Patching & Uptime" "Last Patch" "Fail" "Query failed" $_.Exception.Message
    }

    try {
        $bootTime = (Get-CimInstance Win32_OperatingSystem -ComputerName $Server -ErrorAction Stop).LastBootUpTime
        $upHrs    = [math]::Round(((Get-Date) - $bootTime).TotalHours, 1)
        $upDays   = [math]::Round($upHrs / 24, 1)
        $st       = if ($upHrs -gt 2) { "Pass" } else { "Warning" }
        $rem      = if ($st -ne "Pass") { "Server rebooted recently ($upHrs hrs ago). Monitor stability." } else { "" }
        Add-R $Server "Patching & Uptime" "Uptime" $st "$upDays days ($upHrs hrs since last boot)" "" $rem
    } catch {
        Add-R $Server "Patching & Uptime" "Uptime" "Fail" "Query failed" $_.Exception.Message
    }

    # 15. EVENT LOGS
    $logNames = @("System", "Application", "Security")
    if ($isDC)       { $logNames += @("Directory Service", "DNS Server", "DFS Replication") }
    if ($isExchange) { $logNames += "MSExchange Management" }
    $logNames = $logNames | Sort-Object -Unique

    foreach ($logName in $logNames) {
        try {
            $events = Get-WinEvent -ComputerName $Server -MaxEvents 5 -ErrorAction SilentlyContinue -FilterHashtable @{
                LogName   = $logName
                Level     = 1, 2
                StartTime = (Get-Date).AddDays(-1)
            }
            if ($events) {
                $detail = ""
                foreach ($e in $events) {
                    $msg = ($e.Message -replace "[\r\n\t]+", " ")
                    if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 217) + "..." }
                    $detail += "<b>[ID $($e.Id)] [$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm'))]</b> $msg<br/>"
                }
                Add-R $Server "Event Logs" "Log: $logName" "Warning" "$($events.Count) critical/error event(s) in last 24h" $detail `
                      "Review logs: <code>Get-WinEvent -ComputerName $Server -LogName '$logName' -MaxEvents 20</code>"
            } else {
                Add-R $Server "Event Logs" "Log: $logName" "Pass" "No critical errors in last 24h"
            }
        } catch {
            Add-R $Server "Event Logs" "Log: $logName" "Info" "N/A" "Log unreachable or access denied."
        }
    }

    return $r
}
#endregion

#region DOMAIN-WIDE CHECKS (ACCURATE USER & MEMBER DISPLAY NAMES)
$DomainWide = [System.Collections.Generic.List[PSCustomObject]]::new()
function Add-DW {
    param($Check, $Status, $Value, $Note = "", $Remediation = "")
    $DomainWide.Add([pscustomobject]@{
        Computer    = "Domain Wide"
        Section     = "Domain Security"
        Check       = $Check
        Status      = $Status
        Value       = $Value
        Note        = $Note
        Remediation = $Remediation
    })
}

# Domain Admins — robust member name resolution (handles null DisplayName)
try {
    $daMembers = try {
        Get-ADGroupMember "Domain Admins" -Recursive -ErrorAction Stop |
            Where-Object { $_.objectClass -eq "user" } |
            ForEach-Object {
                $u = Get-ADUser $_.SamAccountName -Properties DisplayName -ErrorAction SilentlyContinue
                if ($u.DisplayName -and $u.DisplayName.Trim() -ne "") {
                    "$($u.DisplayName) ($($u.SamAccountName))"
                } else {
                    $_.SamAccountName
                }
            }
    } catch { @("Query error — group may exceed member limit") }

    $daArray     = @($daMembers | Where-Object { $_ -and $_.Trim() -ne "" })
    $daCount     = $daArray.Count
    $daLabel     = if ($daCount -eq 1) { "member" } else { "members" }
    $daNamesHtml = if ($daCount -gt 0) { ($daArray | ForEach-Object { "&#8226; $_" }) -join "<br/>" } else { "<i>No user accounts found</i>" }
    $st          = if ($daCount -le 5) { "Pass" } else { "Warning" }
    $rem         = if ($daCount -gt 5) { "Reduce Domain Admins to <= 5. Apply least privilege: <code>Remove-ADGroupMember -Identity 'Domain Admins' -Members 'samAccountName'</code>" } else { "" }
    Add-DW "Domain Admins ($daCount $daLabel)" $st "$daCount account(s)" "Members:<br/>$daNamesHtml" $rem
} catch {
    Add-DW "Domain Admins" "Fail" "Query failed" $_.Exception.Message
}

# Enterprise Admins — robust member name resolution (handles null DisplayName)
try {
    $eaMembers = try {
        Get-ADGroupMember "Enterprise Admins" -Recursive -ErrorAction Stop |
            Where-Object { $_.objectClass -eq "user" } |
            ForEach-Object {
                $u = Get-ADUser $_.SamAccountName -Properties DisplayName -ErrorAction SilentlyContinue
                if ($u.DisplayName -and $u.DisplayName.Trim() -ne "") {
                    "$($u.DisplayName) ($($u.SamAccountName))"
                } else {
                    $_.SamAccountName
                }
            }
    } catch { @("Query error — group may exceed member limit") }

    $eaArray     = @($eaMembers | Where-Object { $_ -and $_.Trim() -ne "" })
    $eaCount     = $eaArray.Count
    $eaLabel     = if ($eaCount -eq 1) { "member" } else { "members" }
    $eaNamesHtml = if ($eaCount -gt 0) { ($eaArray | ForEach-Object { "&#8226; $_" }) -join "<br/>" } else { "<i>No user accounts found</i>" }
    $st          = if ($eaCount -le 3) { "Pass" } else { "Warning" }
    $rem         = if ($eaCount -gt 3) { "Enterprise Admins have full forest authority. Keep <= 3: <code>Remove-ADGroupMember -Identity 'Enterprise Admins' -Members 'samAccountName'</code>" } else { "" }
    Add-DW "Enterprise Admins ($eaCount $eaLabel)" $st "$eaCount account(s)" "Members:<br/>$eaNamesHtml" $rem
} catch {
    Add-DW "Enterprise Admins" "Fail" "Query failed" $_.Exception.Message
}

# Domain Password Policy
try {
    $policy = Get-ADDefaultDomainPasswordPolicy
    $issues = @()
    if (-not $policy.ComplexityEnabled)    { $issues += "Complexity disabled" }
    if ($policy.MinPasswordLength -lt 14)  { $issues += "Min length $($policy.MinPasswordLength) (recommend 14+)" }
    if ($policy.MaxPasswordAge.Days -eq 0) { $issues += "Passwords never expire" }
    if ($policy.LockoutThreshold -eq 0)    { $issues += "No account lockout threshold set" }
    $st  = if ($issues.Count -eq 0) { "Pass" } else { "Warning" }
    $rem = if ($issues.Count -gt 0) { "Enforce password baseline: <code>Set-ADDefaultDomainPasswordPolicy -MinPasswordLength 14 -ComplexityEnabled `$true -LockoutThreshold 5</code>" } else { "" }
    Add-DW "Password Policy" $st `
           "Min=$($policy.MinPasswordLength) chars | Complexity=$($policy.ComplexityEnabled) | Lockout=$($policy.LockoutThreshold)" `
           ($issues -join " | ") $rem
} catch {
    Add-DW "Password Policy" "Fail" "Query failed" $_.Exception.Message
}
#endregion

#region PARALLEL / SEQUENTIAL ENGINE
$AllResults = [System.Collections.Concurrent.ConcurrentBag[PSCustomObject]]::new()
$psVersion  = $PSVersionTable.PSVersion.Major

if ($psVersion -ge 7) {
    Write-Host "PowerShell $psVersion detected — running parallel checks (ThrottleLimit: $ThrottleLimit)" -ForegroundColor Cyan
    $checkFnBody = ${function:Invoke-ServerCheck}
    $dcsCopy     = $DCs

    $parallelResults = $Servers | ForEach-Object -Parallel {
        $Server      = $_
        $DcsCopy     = $using:dcsCopy
        $checkFnBody = $using:checkFnBody
        $fn          = [scriptblock]::Create($checkFnBody)
        & $fn -Server $Server -DomainControllers $DcsCopy
    } -ThrottleLimit $ThrottleLimit

    foreach ($set in $parallelResults) {
        foreach ($row in $set) { $AllResults.Add($row) }
    }
} else {
    Write-Host "PowerShell $psVersion detected — running sequentially." -ForegroundColor Yellow
    foreach ($Server in $Servers) {
        $start = Get-Date
        Write-Host "=== $Server ===" -ForegroundColor Yellow
        $serverResults = Invoke-ServerCheck -Server $Server -DomainControllers $DCs
        foreach ($row in $serverResults) { $AllResults.Add($row) }
        $elapsed = [math]::Round(((Get-Date) - $start).TotalSeconds, 1)
        Write-Host "   Completed in $elapsed sec`n" -ForegroundColor Green
    }
}

foreach ($row in $DomainWide) { $AllResults.Add($row) }
#endregion

#region PER-SERVER RAG STATUS
$ServerRAG = @{}
foreach ($srv in ($AllResults.Computer | Sort-Object -Unique)) {
    $checks = $AllResults | Where-Object { $_.Computer -eq $srv }
    if     ($checks | Where-Object { $_.Status -eq "Fail"    }) { $ServerRAG[$srv] = "Fail"    }
    elseif ($checks | Where-Object { $_.Status -eq "Warning" }) { $ServerRAG[$srv] = "Warning" }
    else                                                        { $ServerRAG[$srv] = "Pass"    }
}
#endregion

#region HTML REPORT RENDERING (CENTURY GOTHIC & RESPONSIVE LAYOUT)
$CountPass  = ($AllResults | Where-Object { $_.Status -eq "Pass"    }).Count
$CountWarn  = ($AllResults | Where-Object { $_.Status -eq "Warning" }).Count
$CountFail  = ($AllResults | Where-Object { $_.Status -eq "Fail"    }).Count
$ReportDate = Get-Date -Format "dd MMM yyyy HH:mm"
$TotalMins  = [math]::Round(((Get-Date) - $GlobalStart).TotalMinutes, 1)

$allComputers = $AllResults.Computer | Sort-Object -Unique
$tocLinks = @()
foreach ($c in $allComputers) {
    $ragVal = $ServerRAG[$c]
    if (-not $ragVal) { $ragVal = "Pass" }
    $rag    = $ragVal.ToLower()
    $anchor = $c -replace '[^a-zA-Z0-9]', '_'
    $tocLinks += "<a href='#$anchor' class='toc-link toc-$rag'>$c</a>"
}
$tocHtml = $tocLinks -join "&nbsp;&nbsp;"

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
      --border: #c5c9e8;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  body {
      font-family: 'Century Gothic', 'CenturyGothic', 'AppleGothic', 'Tw Cen MT', sans-serif;
      background: var(--bg);
      padding: clamp(15px, 3vw, 30px);
      margin: 0;
      color: #1a1a2e;
      position: relative;
  }
  .wrap {
      max-width: 1550px;
      width: 100%;
      margin: auto;
      background: var(--surface);
      padding: clamp(20px, 3vw, 40px);
      border-radius: 12px;
      box-shadow: 0 4px 25px rgba(0,3,102,.12);
      position: relative;
      overflow: hidden;
  }

  /* WATERMARK */
  .wrap::before {
      content: "CONFIDENTIAL — $CompanyDisplayName";
      position: fixed; top: 50%; left: 50%;
      transform: translate(-50%, -50%) rotate(-35deg);
      font-size: clamp(34px, 5.5vw, 66px);
      font-weight: 900;
      color: rgba(0, 3, 102, 0.045);
      white-space: nowrap; pointer-events: none; z-index: 0;
      letter-spacing: 6px; text-transform: uppercase; user-select: none;
      font-family: 'Century Gothic', 'CenturyGothic', sans-serif;
  }
  body::before {
      content: ""; position: fixed; top: 0; left: 0; right: 0; bottom: 0;
      background-image: repeating-linear-gradient(
          -35deg, transparent, transparent 160px,
          rgba(0,3,102,0.011) 160px, rgba(0,3,102,0.011) 161px);
      pointer-events: none; z-index: 0;
  }
  .wrap > * { position: relative; z-index: 1; }

  /* CONFIDENTIAL RIBBON */
  .confidential-ribbon {
      display: block; text-align: center; background: var(--brand);
      color: #fff; font-size: 0.76em; font-weight: 700;
      letter-spacing: 3px; padding: 6px 0; margin-bottom: 16px;
      border-radius: 4px; text-transform: uppercase;
  }

  /* HEADER BAND */
  .header-band {
      background: linear-gradient(135deg, var(--brand) 0%, var(--brand-lt) 100%);
      border-radius: 8px;
      padding: 20px 28px;
      margin-bottom: 18px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 20px;
      flex-wrap: wrap;
  }
  .company-logo { max-height: 80px; max-width: 200px; object-fit: contain; z-index: 2; }
  .header-text { text-align: left; }
  .company-name { font-size: 24px; font-weight: 800; color: #ffffff; text-transform: uppercase; letter-spacing: 2px; }
  .report-title { font-size: 0.95em; color: rgba(255,255,255,0.85); margin-top: 5px; }

  /* SUMMARY */
  .summary {
      background: #f0f2fb; border-left: 5px solid var(--brand);
      padding: 16px 22px; border-radius: 8px; margin: 18px 0;
      text-align: center; font-size: 1.08em; font-weight: 700;
  }
  .s-pass  { color: var(--pass); }
  .s-warn  { color: var(--warn); }
  .s-fail  { color: var(--fail); }

  /* TOC JUMP TO SERVER */
  .toc       { background: #f4f5fb; border: 1px solid var(--border);
               border-radius: 8px; padding: 14px 20px; margin: 18px 0; line-height: 2.6; }
  .toc-title { font-weight: 800; color: var(--brand); margin-bottom: 6px; font-size: 0.9em; }
  .toc-link  { text-decoration: none; padding: 4px 12px; border-radius: 5px;
               font-size: 0.82em; font-weight: 700; margin: 2px; display: inline-block; }
  .toc-pass    { color: var(--pass); background: #edfaf3; border: 1px solid #a3d9b6; }
  .toc-warning { color: #7d4e06; background: #fef8ec; border: 1px solid #f5d78e; }
  .toc-fail    { color: #8b1a17; background: #fdf0ef; border: 1px solid #f0b0ad; }

  /* SERVER HEADINGS */
  h2 { color: var(--brand); border-left: 5px solid var(--brand); padding: 8px 16px;
       display: flex; align-items: center; justify-content: space-between; margin-top: 38px;
       font-size: 1.08em; background: #f0f2fb; border-radius: 0 7px 7px 0; }
  .rag-badge   { display: inline-block; padding: 3px 13px; border-radius: 12px;
                 font-size: 0.72em; font-weight: 800; color: #fff; letter-spacing: 1px; }
  .rag-pass    { background: var(--pass); }
  .rag-warning { background: var(--warn); }
  .rag-fail    { background: var(--fail); }
  .top-link    { font-size: 0.74em; color: var(--brand); text-decoration: none; font-weight: 700; }

  /* SECTION SUB-HEADERS */
  .section-header td {
      background: var(--brand) !important;
      color: #ffffff !important;
      font-weight: 700; font-size: 0.8em;
      letter-spacing: 1.5px; text-transform: uppercase;
      padding: 8px 12px !important;
  }

  /* OFFLINE BANNER */
  .offline { background: #dde0f0; color: var(--brand); padding: 10px 16px;
             border-radius: 6px; font-style: italic; margin: 8px 0; font-size: 0.93em;
             border-left: 4px solid var(--brand); font-weight: 600; }

  /* RESPONSIVE TABLE WRAPPER */
  .table-responsive { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; margin: 8px 0 22px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.9em; min-width: 650px; }
  th    { background: var(--brand); color: #fff; padding: 10px 12px; text-align: left; }
  td    { padding: 9px 12px; border-bottom: 1px solid #e5e8f0; vertical-align: top; }
  tr:hover td { background: #f4f5fb; }

  .pass    { color: var(--pass); font-weight: 700; }
  .warning { color: var(--warn); font-weight: 700; }
  .fail    { color: var(--fail); font-weight: 700; }
  .info    { color: var(--brand); font-weight: 700; }

  code  { background: #f1f5f9; color: #000366; padding: 2px 6px; border-radius: 4px; font-family: Consolas, monospace; font-size: 12px; border: 1px solid #cbd5e1; word-break: break-word; }
  .note { font-size: 0.83em; color: #2c2c2c; background: #f4f5fb;
          padding: 7px 10px; border-left: 4px solid var(--brand); line-height: 1.5; margin-bottom: 4px; }
  .rem-box { background: #fefce8; border-left: 4px solid #eab308; padding: 6px 10px; margin-top: 5px; font-size: 12px; color: #713f12; line-height: 1.45; }
  hr    { border: 0; border-top: 1px solid #dde0f0; margin: 4px 0; }

  /* FOOTER */
  .footer { text-align: center; color: #999; font-size: 0.81em; margin-top: 28px;
            border-top: 2px solid var(--brand); padding-top: 14px; }

  @media (max-width: 768px) {
      .header-band { flex-direction: column; text-align: center; }
      .header-text { text-align: center; }
      h2 { flex-direction: column; align-items: flex-start; gap: 8px; }
  }
</style>
"@

$headerInner = @"
<div class='header-text'>
    <div class='company-name'>$CompanyDisplayName</div>
    <div class='report-title'>&#128203; Microsoft Windows Infrastructure &mdash; Health Check Report</div>
</div>
$LogoHtml
"@

$htmlTop = @"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>$CompanyDisplayName &mdash; Infrastructure Health Check</title>
  $css
</head>
<body id="top">
<div class="wrap">
  <span class="confidential-ribbon">&#128274; Confidential &mdash; Internal Use Only &mdash; $CompanyDisplayName</span>

  <div class="header-band">
    $headerInner
  </div>

  <div class="summary">
    &#128197; $ReportDate &nbsp;&nbsp;|&nbsp;&nbsp;
    <span class="s-pass">&#10003; $CountPass Passed</span> &nbsp;|&nbsp;
    <span class="s-warn">&#9888; $CountWarn Warnings</span> &nbsp;|&nbsp;
    <span class="s-fail">&#10007; $CountFail Failed</span>
  </div>

  <div class="toc">
    <div class="toc-title">&#128269; Jump to Server:</div>
    $tocHtml
  </div>
"@

$htmlBody = ""

foreach ($comp in $allComputers) {
    $anchor   = $comp -replace '[^a-zA-Z0-9]', '_'
    $ragVal   = $ServerRAG[$comp]
    if (-not $ragVal) { $ragVal = "Pass" }
    $ragClass = "rag-$($ragVal.ToLower())"
    $ragLabel = $ragVal.ToUpper()

    $htmlBody += "`n<h2 id='$anchor'><span>&#128268;&nbsp;$comp <span class='rag-badge $ragClass'>$ragLabel</span></span><a href='#top' class='top-link'>&#11014; Back to Top</a></h2>`n"

    $compChecks = $AllResults | Where-Object { $_.Computer -eq $comp }
    $isOffline  = ($compChecks | Where-Object { $_.Check -eq "Ping" -and $_.Status -eq "Fail" }) -and ($compChecks.Count -le 2)
    $noWinRM    = $compChecks | Where-Object { $_.Check -eq "WinRM (5985)" -and $_.Status -eq "Fail" }

    if ($isOffline) {
        $htmlBody += "<div class='offline'>&#128683;&nbsp; Server did not respond to ping — all remote checks were skipped.</div>`n"
    } elseif ($noWinRM) {
        $htmlBody += "<div class='offline'>&#9888;&nbsp; Server is reachable but WinRM port 5985 is closed — remote checks were skipped.</div>`n"
    }

    $htmlBody += "<div class='table-responsive'><table>`n<tr><th style='width:22%'>Check</th><th style='width:8%'>Status</th><th style='width:24%'>Value</th><th>Notes &amp; Remediation Plan</th></tr>`n"

    $compSections = $compChecks | Select-Object -ExpandProperty Section | Sort-Object -Unique
    $orderedSections = @()
    foreach ($so in $SectionOrder) {
        if ($compSections -contains $so) { $orderedSections += $so }
    }
    foreach ($cs in $compSections) {
        if ($orderedSections -notcontains $cs) { $orderedSections += $cs }
    }

    foreach ($section in $orderedSections) {
        $htmlBody += "<tr class='section-header'><td colspan='4'>&#9656;&nbsp; $section</td></tr>`n"
        $sectionRows = $compChecks | Where-Object { $_.Section -eq $section }

        foreach ($row in $sectionRows) {
            $cls  = $row.Status.ToLower()
            $note = if ($row.Note) { "<div class='note'>$($row.Note)</div>" } else { "" }
            $rem  = if ($row.Remediation) { "<div class='rem-box'><b>Action Plan:</b> $($row.Remediation)</div>" } else { "" }
            $val  = $row.Value

            # Disk: inline colour formatting for free %
            if ($row.Check -match "^Disk" -and $row.Value -match "([\d\.]+) GB free of ([\d\.]+) GB \(([\d\.]+)%\)") {
                $freeGB  = $Matches[1]; $totalGB = $Matches[2]; $pct = $Matches[3]
                $pctCol  = if ([double]$pct -le 10) { "#b52b27" } elseif ([double]$pct -le 20) { "#b8730a" } else { "#1a7a3c" }
                $val     = "$freeGB GB / $totalGB GB &nbsp;<span style='color:$pctCol;font-weight:700;'>($pct% free)</span>"
            }

            $htmlBody += "<tr><td>$($row.Check)</td><td class='$cls'>$($row.Status)</td><td>$val</td><td>$note$rem</td></tr>`n"
        }
    }

    $htmlBody += "</table></div>`n"
}

$htmlBottom = @"
  <div class="footer">
    &#128274; This report is confidential and intended for authorised <strong>$CompanyDisplayName</strong> IT personnel only.<br/>
    Generated by AHC_v6.1.ps1 &bull; $($Servers.Count) servers checked &bull; Completed in $TotalMins minutes &bull; $ReportDate
  </div>
</div>
</body>
</html>
"@

($htmlTop + $htmlBody + $htmlBottom) | Out-File -FilePath $ReportFile -Encoding UTF8 -Force
Write-Host "`nReport saved successfully: $ReportFile" -ForegroundColor Green
#endregion

#region EMAIL — MICROSOFT GRAPH API WITH ACTION PLANS
if     ($CountFail -gt 0) { $overallStatus = "requires your attention";  $statusEmoji = "🔴" }
elseif ($CountWarn -gt 0) { $overallStatus = "has some items to review"; $statusEmoji = "🟡" }
else                       { $overallStatus = "is looking healthy";       $statusEmoji = "🟢" }

$topIssues = $AllResults | Where-Object { $_.Status -in @("Fail", "Warning") }
$issueCardsHtml = ""

if ($topIssues.Count -gt 0) {
    foreach ($issue in ($topIssues | Select-Object -First 8)) {
        $isFail   = $issue.Status -eq "Fail"
        $themeCol = if ($isFail) { "#b52b27" } else { "#b8730a" }
        $bgCol    = if ($isFail) { "#fdf0ef" } else { "#fef8ec" }
        $issueCardsHtml += @"
        <div style="background: $bgCol; border-left: 4px solid $themeCol; padding: 12px; margin-bottom: 12px; border-radius: 4px;">
            <div style="font-weight: 700; color: #1a1a2e;">[$($issue.Status.ToUpper())] $($issue.Computer) &ndash; $($issue.Check)</div>
            <div style="color: #334155; margin: 4px 0; font-size: 13px;"><b>Finding:</b> $($issue.Value)</div>
            $(if ($issue.Remediation) { "<div style='color: #000366; font-size: 12.5px; margin-top: 4px;'><b>Action Plan:</b> $($issue.Remediation)</div>" } else { "" })
        </div>
"@
    }
} else {
    $issueCardsHtml = "<p style='color: #1a7a3c; font-weight: bold;'>&#10004; Zero issues or warnings detected across any server.</p>"
}

$emailBody = @"
<div style="font-family: 'Century Gothic', 'CenturyGothic', 'AppleGothic', 'Tw Cen MT', sans-serif; font-size: 15px; color: #1a1a2e; max-width: 680px;">

  <p>Hi Team,</p>

  <p>
    The automated Windows Server infrastructure health check for <strong style="color:#000366;">$CompanyDisplayName</strong> has completed
    and the environment <strong>$overallStatus $statusEmoji</strong>.
  </p>

  <p>Here's a quick snapshot of this run:</p>

  <table style="border-collapse:collapse; margin: 12px 0 22px; width: 340px; border-radius:8px; overflow:hidden;">
    <tr>
      <td style="padding:10px 16px; background:#edfaf3; font-weight:600; color:#1a7a3c;">&#10003;&nbsp; Passed</td>
      <td style="padding:10px 16px; background:#edfaf3; font-weight:700; color:#1a7a3c; text-align:right;">$CountPass</td>
    </tr>
    <tr>
      <td style="padding:10px 16px; background:#fef8ec; font-weight:600; color:#7d4e06;">&#9888;&nbsp; Warnings</td>
      <td style="padding:10px 16px; background:#fef8ec; font-weight:700; color:#7d4e06; text-align:right;">$CountWarn</td>
    </tr>
    <tr>
      <td style="padding:10px 16px; background:#fdf0ef; font-weight:600; color:#8b1a17;">&#10007;&nbsp; Failed</td>
      <td style="padding:10px 16px; background:#fdf0ef; font-weight:700; color:#8b1a17; text-align:right;">$CountFail</td>
    </tr>
  </table>

  <h3 style="color: #000366; border-bottom: 2px solid #000366; padding-bottom: 6px; margin-top: 25px;">Prioritized Action Items</h3>
  $issueCardsHtml

  <p style="margin-top: 20px;">
    The complete report is attached as an HTML file. Open it in any browser for a per-server breakdown, disk capacity charts, RAID and physical drive health, backup engine status (Veeam/Veritas), AD Certificate Services, Active Directory replication status, Exchange database copy states, and certificate lifecycles.
  </p>

  <p>
    Thank You.<br/><br/>
    <strong style="color:#000366;">$CompanyDisplayName &mdash; Automated Infrastructure Monitoring</strong><br/>
    <span style="color:#aaa; font-size:0.85em;">
      Automated message generated on $ReportDate. Please do not reply to this mailbox.
    </span>
  </p>

  <hr style="border:0; border-top:2px solid #000366; margin: 22px 0;" />
  <p style="font-size:0.8em; color:#999;">
    &#128274; This email and its attachment are confidential and intended solely for
    authorised <strong>$CompanyDisplayName</strong> IT personnel.
  </p>

</div>
"@

try {
    $tokenBody = @{
        grant_type    = "client_credentials"
        scope         = "https://graph.microsoft.com/.default"
        client_id     = $ClientId
        client_secret = $ClientSecret
    }
    $token = Invoke-RestMethod -Method POST -ContentType "application/x-www-form-urlencoded" `
                 -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
                 -Body $tokenBody

    $b64 = [System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($ReportFile))

    $mail = @{
        message = @{
            subject      = "[$CompanyDisplayName] Windows Infrastructure Health Check &bull; $(Get-Date -Format 'dd MMM yyyy')"
            body         = @{ contentType = "HTML"; content = $emailBody }
            toRecipients = @(
                foreach ($r in $Recipients) {
                    @{ emailAddress = @{ address = $r.Trim() } }
                }
            )
            attachments  = @(
                @{
                    "@odata.type" = "#microsoft.graph.fileAttachment"
                    name          = (Split-Path $ReportFile -Leaf)
                    contentType   = "text/html"
                    contentBytes  = $b64
                }
            )
        }
    }

    Invoke-RestMethod -Method POST `
        -Uri "https://graph.microsoft.com/v1.0/users/$Sender/sendMail" `
        -Headers @{ Authorization = "Bearer $($token.access_token)" } `
        -Body ($mail | ConvertTo-Json -Depth 10) `
        -ContentType "application/json"

    Write-Host "Mail sent successfully to: $($Recipients -join ', ')" -ForegroundColor Green
} catch {
    Write-Error "Mail send failed: $($_.Exception.Message)"
}
#endregion

Stop-Transcript