<#
.SYNOPSIS
    Offline, read-only compromise triage for IIS servers exposed to
    CVE-2026-142748 (NemesIIS, ASP.NET dynamic-compilation RCE) and
    CVE-2026-145705 (iis2bleed, HTTP.sys memory disclosure).

.DESCRIPTION
    Runs locally on the suspect server (no network needed). Changes nothing on
    the host: it only reads config, logs, event logs, files and registry, and
    writes its report to -OutputPath.

    It answers: "was this server just probed, or did the attacker get code
    execution / escalate / persist?" Findings are graded:

      CRITICAL  evidence of code execution, escalation, credential theft or
                persistence. The verdict separates EXPLOITED (payload / whoami-
                style check commands ran, nothing after) from COMPROMISED
                (post-exploitation found -> rebuild)
      HIGH      strong indicators that need a human to confirm
      MEDIUM    probing / suspicious but not proof of execution
      INFO      context (patch state, config, blind spots)

    Checks:
      1. Patch state (.NET Framework KBs for NemesIIS, OS KBs for iis2bleed)
      2. IIS config: app pool identities, native modules, web roots, machineKeys
      3. Web roots: webshell content, files new/changed since -Since
      4. Temporary ASP.NET Files: generated sources/assemblies with shell code
      5. IIS W3SVC logs: NemesIIS exploit URI patterns (from Microsoft's WAF
         rule), requests to suspicious files, command-style queries
      6. HTTPERR logs: malformed-request spikes (iis2bleed probing)
      7. Process creation (4688 / Sysmon 1): children of w3wp.exe, LSASS dumping,
         known escalation tools (GodPotato, PrintSpoofer, ...)
      8. Running processes: w3wp children now, miners
      9. Persistence: users/admins, services, tasks, Run keys, WMI, IFEO
     10. Defender detections/exclusions, log clearing, PowerShell script blocks
     11. File sweep of staging dirs for tools dropped since -Since
     12. Huntress NemesIIS IOCs (NemesIIS-IOCs.csv next to this script):
         hashes, file names/paths, IPs, domains; C:\Windows\Temp\o_xxxxxx.txt
         and KB<digits>.tmp command-output files; compiled payloads in
         Temporary ASP.NET Files; exploit fingerprint in IIS logs

.PARAMETER IocFile
    IOC list in Huntress's CSV format (type,data,info). Default: NemesIIS-IOCs.csv
    beside the script. Drop in newer Huntress lists from
    github.com/huntresslabs/threat-intel as they are published.

.PARAMETER LogPath
    Extra IIS log folder(s) to scan, e.g. logs copied off a server.

.PARAMETER Since
    Start of the window to examine. Default: 30 days ago. Set it to before the
    earliest date the server could have been exposed (e.g. -Since 2026-11-01).

.PARAMETER OutputPath
    Folder for the report. Default: .\IIS-Triage-<host>-<timestamp>

.PARAMETER SkipLogs
    Skip the IIS/HTTPERR log scan (fastest run).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Invoke-IISCompromiseTriage.ps1 -Since 2026-11-01 -OutputPath E:\triage

.NOTES
    Run as Administrator in Windows PowerShell 5.1 (or later).
    Absence of findings is not proof of a clean host: see the "Blind spots"
    section of the summary.
#>
[CmdletBinding()]
param(
    [datetime]$Since = (Get-Date).AddDays(-30),
    [string]$OutputPath,
    [switch]$SkipLogs,
    [int]$MaxContentScanKB = 2048,
    # IOC list in Huntress's CSV format (type,data,info). Defanged values ([.] / hxxp) are fine.
    [string]$IocFile = '',
    # Extra IIS log folders to scan, e.g. logs copied off a server for offline review
    [string[]]$LogPath = @()
)

$ErrorActionPreference = 'Continue'
# PS 5.1 Export-Csv defaults to ASCII, which turns the exploit's Unicode quote / line separator into '?'
$PSDefaultParameterValues['Export-Csv:Encoding'] = 'UTF8'
$Host_ = $env:COMPUTERNAME
if (-not $OutputPath) {
    $OutputPath = Join-Path (Get-Location) ("IIS-Triage-{0}-{1}" -f $Host_, (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

$Findings  = New-Object System.Collections.Generic.List[object]
$BlindSpots = New-Object System.Collections.Generic.List[string]

function Add-Finding {
    param([ValidateSet('CRITICAL','HIGH','MEDIUM','INFO')][string]$Severity,
          [string]$Category, [string]$Detail, [string]$Evidence = '', $Time = $null)
    $Findings.Add([pscustomobject]@{
        Severity = $Severity; Category = $Category; Time = $Time
        Detail = $Detail; Evidence = $Evidence
    })
    $color = @{ CRITICAL='Red'; HIGH='Yellow'; MEDIUM='Cyan'; INFO='Gray' }[$Severity]
    Write-Host ("  [{0}] {1}: {2}" -f $Severity, $Category, $Detail) -ForegroundColor $color
}

function Write-Section([string]$t) { Write-Host "`n== $t ==" -ForegroundColor Green }

function Get-EventsSafe {
    param([hashtable]$Filter)
    try { Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop }
    catch {
        if ($_.Exception.Message -notmatch 'No events were found') {
            $BlindSpots.Add("Could not read $($Filter.LogName) $($Filter.Id): $($_.Exception.Message)")
        }
        @()
    }
}

function Get-EvtData($e) {
    $h = @{}
    $x = [xml]$e.ToXml()
    foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = $d.'#text' } }
    $h
}

function Open-SharedReader([string]$path) {
    $fs = New-Object System.IO.FileStream($path, 'Open', 'Read', 'ReadWrite,Delete')
    New-Object System.IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
}

# Recursive file listing that does not descend into junctions/symlinks
# (Get-ChildItem -Recurse loops forever on ProgramData\Application Data).
function Get-FilesSafe([string]$Root) {
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($Root)
    while ($stack.Count) {
        $dir = $stack.Pop()
        try { $di = New-Object IO.DirectoryInfo($dir) } catch { continue }
        try { foreach ($f in $di.GetFiles()) { $f } } catch {}
        try {
            foreach ($sub in $di.GetDirectories()) {
                if (-not ($sub.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($sub.FullName) }
            }
        } catch {}
    }
}

# Read a file as text for string matching, including UTF-16 strings in binaries (DLLs)
function Get-FileStrings([string]$path, [int]$maxBytes) {
    try {
        $fi = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($fi.Length -gt $maxBytes) { return $null }
        $b = [IO.File]::ReadAllBytes($path)
        [Text.Encoding]::UTF8.GetString($b) + "`n" + [Text.Encoding]::Unicode.GetString($b)
    } catch { $null }
}

# --- IOC list (Huntress format) ---
$IocHashes = @{}; $IocIPs = @{}; $IocDomains = @{}; $IocNames = @{}; $IocPaths = New-Object System.Collections.Generic.List[string]
function ConvertFrom-Defanged([string]$s) { ($s -replace '\[\.\]', '.' -replace '^hxxp', 'http').Trim() }
if (-not $IocFile) {
    # $PSScriptRoot can be empty in param defaults on Windows PowerShell; resolve it here instead.
    $scriptDir = $PSScriptRoot
    if (-not $scriptDir -and $MyInvocation.MyCommand.Path) { $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
    if (-not $scriptDir) { $scriptDir = (Get-Location).Path }
    $IocFile = Join-Path $scriptDir 'NemesIIS-IOCs.csv'
}
if (-not (Test-Path $IocFile)) {
    Write-Warning "IOC file not found: $IocFile - hash/IP/domain/file-name IOC checks will be skipped. Put NemesIIS-IOCs.csv next to the script or pass -IocFile."
}
if ($IocFile -and (Test-Path $IocFile)) {
    foreach ($row in (Import-Csv $IocFile)) {
        $v = ConvertFrom-Defanged $row.data
        if (-not $v) { continue }
        switch ($row.type) {
            'sha256'         { $IocHashes[$v.ToUpper()] = $row.info }
            'ip'             { $IocIPs[$v] = $row.info }
            'ip_port'        { $IocIPs[($v -split ':')[0]] = "$v $($row.info)" }
            'domain'         { $IocDomains[$v.ToLower()] = $row.info }
            'filename'       { $IocNames[$v.ToLower()] = $row.info }
            'file_path'      { $IocPaths.Add($v) }
            # Full-path IOCs match on the path only: C:\Windows\Temp\svchost.exe must not flag every svchost.exe
            'file_path_name' { if ($v -notmatch '[\[\]\{\}]|\.\.\.') { $IocPaths.Add($v) } }
            'url'            { try { $u = [uri]$v; if ($u.Host -match '^[\d.]+$') { $IocIPs[$u.Host] = $v } else { $IocDomains[$u.Host.ToLower()] = $v } } catch {} }
        }
    }
    Write-Host ("IOC file: {0} ({1} hashes, {2} IPs, {3} domains, {4} file names, {5} paths)" -f $IocFile, $IocHashes.Count, $IocIPs.Count, $IocDomains.Count, $IocNames.Count, $IocPaths.Count)
}

# ---------------------------------------------------------------------------
# Indicator definitions
# ---------------------------------------------------------------------------

# NemesIIS: derived from Microsoft's Azure WAF rule (quote, comma, digits, ')',
# line terminator in the request path, in many encodings). Matched against the
# raw log line URI fields.
$NemesUriRegex = [regex]'(?i)%u(0022|201c|201d|ff02|002c|ff0c|0029|ff09|000a|000d|0085|2028|2029|0000)|%e2%80%(9c|9d|a8|a9)|%ef%bc%(82|8c|89)|%c2%85|%ff02|[\u201C\u201D\uFF02\uFF0C\uFF09\u2028\u2029\u0085]|"\s*,\s*\d+'

# NemesIIS public-exploit fingerprint (Huntress, Dec 2026): path starts '/:' + quote + ',1)',
# injected VB ('Shared Sub New', 'Sub R(__ctrl)', '#Const P=1'), markers, and '/.../' traversal
# to the aspnet_webadmin default.aspx carrier in WinSxS or ASP.NETWebAdminFiles.
$NemesFingerprintRegex = [regex]'(?i)\s/:.{0,3},1\)|Shared\+Sub\+New|Sub\+R\(__ctrl\)|#Const\+P=1|NEMESIIS|__NEM_|(/\.\.\.){5,}/Windows/(WinSxS/[^/ ]*aspnet_webadmin|Microsoft\.NET/Framework\d*/v[\d.]+/ASP\.NETWebAdminFiles)|/\(X\(A\)\)/'
# Payload that runs OS commands (vs. a proof-of-concept that only echoes a marker)
$ExecPayloadRegex = [regex]'(?i)(WScript\.Shell|\.Exec\(|Process\.Start|ProcessStartInfo|cmd(\.exe)?(\+|%20|\s)/c|powershell|Interaction\.Shell|\bShell\()'
# Command lines seen in NemesIIS post-exploitation (Huntress)
$NemesCmdRegex = '(?i)(>\s*C:\\Windows\\TEMP\\o_[a-z0-9]{6}\.txt|C:\\Windows\\Temp\\KB\d+\.tmp|findstr\s.*(machineKey|connectionString|AWS_SECRET)|set\s+/a\s+\d+\s*[-+]\s*\d+|NEMESIIS|__NEM_|echo\s+\S+\s*&\s*whoami)'

# Command / webshell style parameters in query strings
$CmdQueryRegex = [regex]'(?i)(\b(cmd|exec|command|shell|execute)=|whoami|powershell|cmd(\.exe)?(\+|%20)/c|certutil|bitsadmin|net(\+|%20)(user|localgroup)|systeminfo|ipconfig|nltest|invoke-|frombase64|downloadstring|godpotato|printspoofer)'

# Webshell / injected code content
$WebshellContentRegex = [regex]'(?i)(eval\s*\(\s*Request|Request\.(Item|Form|Params|QueryString)\s*\[[^\]]*\]\s*,\s*"unsafe"|"unsafe"\s*\)|ProcessStartInfo|Process\.Start\s*\(|cmd\.exe|powershell(\.exe)?\s|Assembly\.Load\s*\(|Convert\.FromBase64String\s*\(\s*Request|System\.Reflection\.Assembly|CreateObject\s*\(\s*"WScript\.Shell"|WScript\.Shell|Shell\.Application|ActiveXObject|<%@\s*Page\s+Language\s*=\s*"?Jscript|VirtualAlloc|CreateRemoteThread|GodPotato|PrintSpoofer)'

# Tools reported in NemesIIS post-exploitation + common follow-on tooling
$ToolNameRegex = [regex]'(?i)(potato|printspoofer|mimikatz|mimilib|xmrig|xmr-stak|nbminer|lolminer|t-rex|stratum|nssm|frpc|frps|chisel|ngrok|plink|rclone|megasync|procdump|nanodump|sharphound|rubeus|seatbelt|winpeas|lazagne|pypykatz|cobaltstrike|beacon\.exe|sliver|havoc|meterpreter|netcat|\bnc\.exe|nc64|socat|psexe?c|impacket|webshell|aspxspy|behinder|godzilla|antsword|chopper)'

# Processes that are normal children of w3wp (dynamic compilation, crash handling)
$BenignW3wpChildren = @('csc.exe','vbc.exe','cvtres.exe','conhost.exe','werfault.exe','w3wp.exe','aspnet_compiler.exe','dotnet.exe','php-cgi.exe','vbcscompiler.exe')
$ReconChildren = '(?i)\\(cmd|powershell|pwsh|whoami|net|net1|netstat|ipconfig|systeminfo|tasklist|quser|query|nltest|certutil|bitsadmin|rundll32|regsvr32|mshta|wscript|cscript|reg|sc|schtasks|wmic|curl|wget|hostname|arp|route|ping|nslookup|klist|dsquery|csvde|adfind|vssadmin|ntdsutil|msiexec|forfiles|findstr|icacls|takeown|attrib|tar|expand)\.exe$'

$LsassRegex = '(?i)(comsvcs(\.dll)?[ ,]+#?(24|MiniDump)|MiniDump|procdump.*lsass|lsass\.(dmp|exe)|sekurlsa|reg(\.exe)?\s+save\s+hklm\\(sam|security|system)|ntdsutil|vssadmin\s+create\s+shadow|nanodump|out-minidump)'

# ---------------------------------------------------------------------------
Write-Host "IIS compromise triage on $Host_  (window: since $($Since.ToString('yyyy-MM-dd HH:mm')))" -ForegroundColor White
Write-Host "Output: $OutputPath"
if (-not $isAdmin) { $BlindSpots.Add('Not run as Administrator: Security log, other users'' profiles and some config could not be read. Re-run elevated.') ; Write-Warning 'Not elevated - results will be incomplete.' }

# ---------------------------------------------------------------------------
Write-Section '1. Patch state'
$os = Get-CimInstance Win32_OperatingSystem
$build = [int]$os.BuildNumber
$ndpRelease = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
$ndpVer = switch ($ndpRelease) {
    { $_ -ge 533320 } { '4.8.1'; break }
    { $_ -ge 528040 } { '4.8'; break }
    { $_ -ge 461808 } { '4.7.2'; break }
    { $_ -ge 461308 } { '4.7.1'; break }
    { $_ -ge 460798 } { '4.7'; break }
    { $_ -ge 394802 } { '4.6.2'; break }
    default { "unknown ($ndpRelease)" }
}
Add-Finding INFO 'System' ("{0} build {1}, .NET Framework {2}, last boot {3}" -f $os.Caption, $os.BuildNumber, $ndpVer, $os.LastBootUpTime)

# From Microsoft's Dec 8 2026 .NET release notes / advisory
$kbMap = @{
    14393 = @{ Name='Server 2016'; Nemes=@('KB5134786','KB5137295'); Bleed=@() }
    17763 = @{ Name='Server 2019'; Nemes=@('KB5137290','KB5137289'); Bleed=@('KB5134640') }
    20348 = @{ Name='Server 2022'; Nemes=@('KB5137287','KB5137284'); Bleed=@('KB5133464') }
    26100 = @{ Name='Server 2025'; Nemes=@('KB5137282');             Bleed=@('KB5134635') }
}
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue)
$cbs = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty PSChildName)
$hotfixes | Select-Object HotFixID, Description, InstalledOn | Export-Csv (Join-Path $OutputPath 'hotfixes.csv') -NoTypeInformation

function Test-KB([string[]]$kbs) {
    foreach ($kb in $kbs) {
        $hf = $hotfixes | Where-Object HotFixID -eq $kb | Select-Object -First 1
        if ($hf) { return "$kb (installed $($hf.InstalledOn))" }
        $num = $kb -replace 'KB',''
        if ($cbs | Where-Object { $_ -match $num }) { return "$kb (found in CBS packages)" }
    }
    return $null
}

if ($build -in 9200, 9600) {
    Add-Finding HIGH 'Patch' 'Windows Server 2012/2012 R2: no NemesIIS fix exists. Server is vulnerable for as long as it is exposed.'
} elseif ($kbMap.ContainsKey($build)) {
    $m = $kbMap[$build]
    $n = Test-KB $m.Nemes
    if ($n) { Add-Finding INFO 'Patch' "NemesIIS (.NET) fix present: $n. Exploitation before that date is still possible." }
    else    { Add-Finding HIGH 'Patch' "NemesIIS (.NET) fix NOT found. Expected one of: $($m.Nemes -join ', ') for $($m.Name) / .NET $ndpVer" }
    if ($m.Bleed.Count -gt 0) {
        $b = Test-KB $m.Bleed
        if ($b) { Add-Finding INFO 'Patch' "iis2bleed (HTTP.sys) fix present: $b" }
        else    { Add-Finding HIGH 'Patch' "iis2bleed (HTTP.sys) fix NOT found. Expected: $($m.Bleed -join ', '). Later cumulative updates also contain it - verify on MSRC." }
    } else {
        Add-Finding INFO 'Patch' "No iis2bleed KB listed for $($m.Name) in the advisory - check MSRC CVE-2026-145705."
    }
} else {
    Add-Finding INFO 'Patch' "Build $build not in KB map - verify patches manually against MSRC."
}

# ---------------------------------------------------------------------------
Write-Section '2. IIS configuration'
$ahcPath = "$env:windir\System32\inetsrv\config\applicationHost.config"
$webRoots = New-Object System.Collections.Generic.List[string]
$logDirs  = New-Object System.Collections.Generic.List[string]
$appPools = @()
if (Test-Path $ahcPath) {
    $ahcItem = Get-Item $ahcPath
    if ($ahcItem.LastWriteTime -ge $Since) {
        Add-Finding MEDIUM 'IIS config' "applicationHost.config modified $($ahcItem.LastWriteTime) (inside window) - diff against a backup in $env:windir\System32\inetsrv\backup / config\history"
    }
    [xml]$ahc = Get-Content $ahcPath -Raw
    $sysAH = $ahc.configuration.'system.applicationHost'

    # App pools and identities
    $poolDefault = $sysAH.applicationPools.applicationPoolDefaults.processModel.identityType
    if (-not $poolDefault) { $poolDefault = 'ApplicationPoolIdentity' }
    foreach ($p in $sysAH.applicationPools.add) {
        $id = $p.processModel.identityType
        if (-not $id) { $id = $poolDefault }
        $user = $p.processModel.userName
        $appPools += [pscustomobject]@{ Pool=$p.name; Identity=$id; User=$user; Runtime=$p.managedRuntimeVersion }
        if ($id -eq 'LocalSystem') {
            Add-Finding HIGH 'IIS config' "App pool '$($p.name)' runs as LocalSystem: NemesIIS RCE = SYSTEM with no escalation needed."
        } elseif ($id -eq 'SpecificUser' -and $user) {
            Add-Finding INFO 'IIS config' "App pool '$($p.name)' runs as account '$user': rotate this password if compromise is confirmed (and if it is a domain account, review its use elsewhere)."
        }
    }
    $appPools | Export-Csv (Join-Path $OutputPath 'apppools.csv') -NoTypeInformation

    # Web roots
    foreach ($site in $sysAH.sites.site) {
        foreach ($app in $site.application) {
            foreach ($vd in $app.virtualDirectory) {
                $pp = [Environment]::ExpandEnvironmentVariables($vd.physicalPath)
                if ($pp -and (Test-Path $pp) -and -not $webRoots.Contains($pp)) { $webRoots.Add($pp) }
            }
        }
        $ld = $site.logFile.directory
        if ($ld) { $ld = [Environment]::ExpandEnvironmentVariables($ld); if (-not $logDirs.Contains($ld)) { $logDirs.Add($ld) } }
    }
    $defLog = $sysAH.sites.siteDefaults.logFile.directory
    if (-not $defLog) { $defLog = '%SystemDrive%\inetpub\logs\LogFiles' }
    $defLog = [Environment]::ExpandEnvironmentVariables($defLog)
    if (-not $logDirs.Contains($defLog)) { $logDirs.Add($defLog) }

    # Native (global) modules - IIS module backdoors live here
    foreach ($gm in $ahc.configuration.'system.webServer'.globalModules.add) {
        $img = [Environment]::ExpandEnvironmentVariables($gm.image)
        $sig = $null
        if (Test-Path $img) { $sig = Get-AuthenticodeSignature $img -ErrorAction SilentlyContinue }
        $signer = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { 'UNSIGNED/missing' }
        if ($signer -notmatch 'O=Microsoft Corporation') {
            $mt = if (Test-Path $img) { (Get-Item $img).LastWriteTime } else { $null }
            Add-Finding HIGH 'IIS module' "Non-Microsoft native module '$($gm.name)' -> $img (signer: $signer, modified $mt). Verify it belongs to a known product (URL Rewrite/ARR are Microsoft; vendor agents may be legit)."
        }
    }
} else {
    Add-Finding INFO 'IIS config' "applicationHost.config not found at $ahcPath"
}
if (-not $webRoots.Contains("$env:SystemDrive\inetpub\wwwroot") -and (Test-Path "$env:SystemDrive\inetpub\wwwroot")) { $webRoots.Add("$env:SystemDrive\inetpub\wwwroot") }
Add-Finding INFO 'IIS config' ("Web roots: " + ($webRoots -join '; '))

# ---------------------------------------------------------------------------
Write-Section '3. Web roots: webshells and recent changes'
$contentExt = '.aspx','.ashx','.asmx','.asax','.ascx','.svc','.cshtml','.vbhtml','.asp','.cer','.cdx','.asa','.soap','.rem','.config','.php','.jsp','.master','.xamlx'
$binExt     = '.dll','.exe','.ps1','.bat','.cmd','.vbs','.js','.hta'
$suspectWebFiles = New-Object System.Collections.Generic.List[object]
$recentWeb = New-Object System.Collections.Generic.List[object]
$machineKeyFiles = New-Object System.Collections.Generic.List[string]

foreach ($root in $webRoots) {
    Get-FilesSafe $root | ForEach-Object {
        $f = $_
        $ext = $f.Extension.ToLower()
        $isRecent = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        if ($IocNames.ContainsKey($f.Name.ToLower())) {
            Add-Finding CRITICAL 'IOC file' "NemesIIS IOC file name in web root: $($f.FullName) ($($IocNames[$f.Name.ToLower()]))" '' $f.CreationTime
        }
        if ($IocHashes.Count -and $ext -ne '.config' -and ($contentExt -contains $ext -or $binExt -contains $ext) -and $f.Length -le ($MaxContentScanKB * 1KB)) {
            $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
            if ($h -and $IocHashes.ContainsKey($h)) { Add-Finding CRITICAL 'IOC file' "Known NemesIIS malware hash in web root: $($f.FullName) = $($IocHashes[$h])" $h $f.CreationTime }
        }
        if ($isRecent -and ($contentExt -contains $ext -or $binExt -contains $ext)) {
            $recentWeb.Add([pscustomobject]@{ Path=$f.FullName; Created=$f.CreationTime; Modified=$f.LastWriteTime; Size=$f.Length })
        }
        if ($contentExt -contains $ext -and $f.Length -le ($MaxContentScanKB * 1KB)) {
            $text = $null
            try { $text = [IO.File]::ReadAllText($f.FullName) } catch {}
            if ($text) {
                if ($ext -eq '.config' -and $text -match '<machineKey[^>]+(validationKey|decryptionKey)\s*=\s*"[0-9A-Fa-f]{16,}') {
                    $machineKeyFiles.Add($f.FullName)
                }
                if ($ext -ne '.config') {
                    $hits = $WebshellContentRegex.Matches($text) | ForEach-Object { $_.Value } | Select-Object -Unique
                    if ($hits) {
                        $rel = $f.FullName.Substring($root.Length).Replace('\','/')
                        $suspectWebFiles.Add([pscustomobject]@{ Path=$f.FullName; UrlPath=$rel; Name=$f.Name; Created=$f.CreationTime; Modified=$f.LastWriteTime; Size=$f.Length; Indicators=($hits -join ' | '); Recent=$isRecent })
                    }
                }
            }
        }
        if ($ToolNameRegex.IsMatch($f.Name)) {
            Add-Finding CRITICAL 'Web root' "Attack-tool-named file in web root: $($f.FullName) (created $($f.CreationTime))" '' $f.CreationTime
        }
    }
}
$recentWeb | Sort-Object Modified | Export-Csv (Join-Path $OutputPath 'webroot_recent_files.csv') -NoTypeInformation
$suspectWebFiles | Export-Csv (Join-Path $OutputPath 'webroot_suspect_content.csv') -NoTypeInformation

foreach ($s in $suspectWebFiles) {
    $sev = if ($s.Recent -or $s.Size -lt 20KB) { 'CRITICAL' } else { 'HIGH' }
    Add-Finding $sev 'Webshell?' "$($s.Path) (created $($s.Created), modified $($s.Modified), $($s.Size) bytes)" $s.Indicators $s.Modified
}
$recentPages = @($recentWeb | Where-Object { $_.Path -match '\.(aspx|ashx|asmx|asp|cer|asa|svc|cshtml|php|jsp|ascx)$' })
if ($recentPages.Count) { Add-Finding HIGH 'Web root' "$($recentPages.Count) executable page(s) created/changed in window - confirm each was a legit deploy (see webroot_recent_files.csv)" }
$recentBins = @($recentWeb | Where-Object { $_.Path -match '\.(dll|exe|ps1|bat|cmd|vbs|hta)$' })
if ($recentBins.Count) { Add-Finding HIGH 'Web root' "$($recentBins.Count) binary/script file(s) created/changed in web roots in window (see webroot_recent_files.csv)" }
if ($machineKeyFiles.Count) {
    Add-Finding INFO 'Keys' ("Explicit <machineKey> in: " + ($machineKeyFiles -join '; ') + ". Rotate these keys (advisory step 5) - iis2bleed can leak them from memory even without RCE; stolen keys enable ViewState deserialization RCE later.")
} else {
    Add-Finding INFO 'Keys' 'No explicit machineKey found (auto-generated keys). Still rotate app credentials/connection strings if any compromise is found.'
}
$rdWeb = @($webRoots | Where-Object { $_ -match '(?i)\\(RDWeb|RpcProxy|RemoteAccess|TSWeb)\b|\\Windows Server\\Bin\\WebApps' })
if ($rdWeb.Count) {
    Add-Finding HIGH 'Keys' ("RD Web Access / RD Gateway / Essentials Remote Web Access is hosted here (" + ($rdWeb -join '; ') + "). Huntress saw a NemesIIS campaign against these hosts load an in-memory module (m15.dll) that steals the ASP.NET machineKey and leaves nothing on disk. Regenerate machineKeys for these apps even after patching.")
}

# ---------------------------------------------------------------------------
Write-Section '4. Temporary ASP.NET Files (dynamic compilation output)'
$tempAspRoots = @(
    "$env:windir\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework\v4.0.30319\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework64\v2.0.50727\Temporary ASP.NET Files",
    "$env:windir\Microsoft.NET\Framework\v2.0.50727\Temporary ASP.NET Files"
) | Where-Object { Test-Path $_ }
$tempAspRoots = @($tempAspRoots)
# Custom tempDirectory from root web.config files
foreach ($fw in 'Framework','Framework64') {
    $rwc = "$env:windir\Microsoft.NET\$fw\v4.0.30319\Config\web.config"
    if (Test-Path $rwc) {
        $m = [regex]::Match((Get-Content $rwc -Raw), '<compilation[^>]*tempDirectory\s*=\s*"([^"]+)"')
        if ($m.Success -and (Test-Path $m.Groups[1].Value)) { $tempAspRoots += $m.Groups[1].Value }
    }
}
$tempRecent = New-Object System.Collections.Generic.List[object]
$compiledCarriers = New-Object System.Collections.Generic.List[object]
$carrierRegex = '(?i)aspnet_webadmin|ASP\.NETWebAdminFiles|/Windows/WinSxS/|NEMESIIS|__NEM_'
foreach ($t in $tempAspRoots) {
    $all = @(Get-FilesSafe $t)
    # .compiled files map each compiled assembly to the virtual path ASP.NET compiled it from.
    # A virtual path pointing at the WinSxS / ASP.NETWebAdminFiles carrier = NemesIIS payload was compiled.
    $carrierAsm = @{}
    foreach ($c in ($all | Where-Object { $_.Extension -eq '.compiled' })) {
        $x = Get-FileStrings $c.FullName 65536
        if (-not $x) { continue }
        $vp = [regex]::Match($x, 'virtualPath="([^"]*)"').Groups[1].Value
        $asm = [regex]::Match($x, 'assembly="([^"]*)"').Groups[1].Value
        if ($vp -match $carrierRegex -or $vp -match '^/:') {
            $carrierAsm[$asm] = $vp
            $compiledCarriers.Add([pscustomobject]@{ Compiled=$c.FullName; Created=$c.CreationTime; Assembly=$asm; VirtualPath=$vp })
        }
    }
    foreach ($f in $all) {
        $recent = ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)
        $isCarrierDll = ($f.Extension -eq '.dll' -and $carrierAsm.ContainsKey($f.BaseName))
        if ($recent) { $tempRecent.Add([pscustomobject]@{ Path=$f.FullName; Created=$f.CreationTime; Size=$f.Length; NemesIISPayload=$isCarrierDll }) }
        if (-not ($recent -or $isCarrierDll)) { continue }
        if ($f.Extension -notin '.cs','.vb','.cmdline','.out','.err','.dll') { continue }
        $text = Get-FileStrings $f.FullName ($MaxContentScanKB * 1KB)
        if (-not $text) { continue }
        $exec = $ExecPayloadRegex.Matches($text) | ForEach-Object { $_.Value } | Select-Object -Unique
        $marks = [regex]::Matches($text, '(?i)NEMESIIS[\w:-]*|__NEM_\w*') | ForEach-Object { $_.Value } | Select-Object -Unique
        if ($isCarrierDll -or $marks) {
            if ($exec) { Add-Finding CRITICAL 'Exploit: command execution' "Compiled NemesIIS payload that runs OS commands: $($f.FullName) (from $($carrierAsm[$f.BaseName]))" (($exec + $marks) -join ' | ') $f.CreationTime }
            else       { Add-Finding CRITICAL 'Exploit: code ran' "Compiled NemesIIS payload (attacker code ran inside w3wp): $($f.FullName)" ($marks -join ' | ') $f.CreationTime }
        } elseif ($f.Extension -ne '.dll') {
            $hits = $WebshellContentRegex.Matches($text) | ForEach-Object { $_.Value } | Select-Object -Unique
            if ($hits) { Add-Finding CRITICAL 'Compiled source' "Generated source with shell/loader code: $($f.FullName)" ($hits -join ' | ') $f.CreationTime }
            if ($text -match '[\u2028\u2029\u0085\uFF02\u201C\u201D]') { Add-Finding CRITICAL 'Exploit: code ran' "Generated source contains NemesIIS-style line separator / quote characters: $($f.FullName)" '' $f.CreationTime }
        }
    }
}
$compiledCarriers | Export-Csv (Join-Path $OutputPath 'nemesiis_compiled_payloads.csv') -NoTypeInformation
if ($compiledCarriers.Count) { Add-Finding INFO 'Exploit: code ran' "$($compiledCarriers.Count) compiled NemesIIS payload(s) found - preserve these Temporary ASP.NET Files folders as evidence (nemesiis_compiled_payloads.csv)." }
$tempRecent | Export-Csv (Join-Path $OutputPath 'temp_aspnet_recent.csv') -NoTypeInformation
Add-Finding INFO 'Compiled source' "$($tempRecent.Count) file(s) in Temporary ASP.NET Files created/changed in window (normal after app restarts/deploys; a burst at an odd hour is worth a look)."

# ---------------------------------------------------------------------------
Write-Section '5/6. IIS and HTTPERR logs'
$iocHits = New-Object System.Collections.Generic.List[object]
$httperrStats = @{}
if (-not $SkipLogs) {
    $suspectNames = @($suspectWebFiles | ForEach-Object { $_.Name.ToLower() }) + @($recentPages | ForEach-Object { [IO.Path]::GetFileName($_.Path).ToLower() }) | Select-Object -Unique
    foreach ($lp in $LogPath) { if ($lp -and -not $logDirs.Contains($lp)) { $logDirs.Add($lp) } }
    $logFiles = @()
    foreach ($d in $logDirs) { if (Test-Path $d) { $logFiles += Get-ChildItem $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since } } }
    if (-not $logFiles) { $BlindSpots.Add('No IIS W3SVC logs found inside the window (logging disabled, rotated, or deleted).') }
    $i = 0
    foreach ($lf in $logFiles) {
        $i++; Write-Progress -Activity 'Scanning IIS logs' -Status $lf.FullName -PercentComplete (100 * $i / $logFiles.Count)
        $fields = $null; $sr = $null
        try {
            $sr = Open-SharedReader $lf.FullName
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim().Split(' '); continue }
                if ($line.StartsWith('#')) { continue }
                $reason = $null
                if ($NemesFingerprintRegex.IsMatch($line)) { $reason = 'NemesIIS-exploit' }
                elseif ($NemesUriRegex.IsMatch($line)) { $reason = 'NemesIIS-pattern' }
                elseif ($CmdQueryRegex.IsMatch($line)) { $reason = 'command-in-request' }
                else {
                    foreach ($n in $suspectNames) { if ($n -and $line.ToLower().Contains($n)) { $reason = "hit-on-suspect-file:$n"; break } }
                }
                if (-not $reason -and $IocIPs.Count -and $fields) {
                    $ci = [Array]::IndexOf($fields, 'c-ip')
                    if ($ci -ge 0) { $cv = $line.Split(' '); if ($cv.Count -gt $ci -and $IocIPs.ContainsKey($cv[$ci])) { $reason = 'ioc-ip' } }
                }
                if ($reason) {
                    $o = [ordered]@{ Reason=$reason; LogFile=$lf.Name; Payload='' }
                    if ($fields) {
                        $v = $line.Split(' ')
                        for ($k = 0; $k -lt [Math]::Min($fields.Count, $v.Count); $k++) {
                            if ($fields[$k] -in 'date','time','s-ip','cs-method','cs-uri-stem','cs-uri-query','c-ip','cs(User-Agent)','sc-status','sc-substatus','time-taken','X-Forwarded-For') { $o[$fields[$k]] = $v[$k] }
                        }
                    } else { $o['Raw'] = $line }
                    if ($reason -like 'NemesIIS*') { $o.Payload = if ($ExecPayloadRegex.IsMatch($line)) { 'command-exec' } elseif ($line -match '(?i)NEMESIIS|Response\.Write|r\.Write') { 'marker/echo' } else { 'other' } }
                    $iocHits.Add([pscustomobject]$o)
                }
            }
        } catch { $BlindSpots.Add("Could not read log $($lf.FullName): $($_.Exception.Message)") }
        finally { if ($sr) { $sr.Close() } }
    }
    Write-Progress -Activity 'Scanning IIS logs' -Completed
    $iocHits | Export-Csv (Join-Path $OutputPath 'iislog_hits.csv') -NoTypeInformation

    # Exploit requests: judge each by outcome. 200 = the injected code compiled and ran
    # (IIS log times are UTC). 5xx = reached the compiler but likely failed. 4xx = rejected.
    $exploit = @($iocHits | Where-Object { $_.Reason -like 'NemesIIS*' })
    foreach ($h in ($exploit | Where-Object { $_.'sc-status' -match '^2' })) {
        $uri = [string]$h.'cs-uri-stem'; $uriShort = $uri.Substring(0, [Math]::Min(300, $uri.Length))
        if ($h.Payload -eq 'command-exec') {
            Add-Finding CRITICAL 'Exploit: command execution' "$($h.date) $($h.time) UTC from $($h.'c-ip'): exploit payload that runs OS commands returned $($h.'sc-status'). The command itself is usually in a request header and is NOT logged - get it from EDR process telemetry." $uriShort
        } else {
            Add-Finding CRITICAL 'Exploit: code ran' "$($h.date) $($h.time) UTC from $($h.'c-ip'): exploit request returned $($h.'sc-status') ($($h.Payload)) - attacker code compiled and ran inside w3wp." $uriShort
        }
    }
    $ex5 = @($exploit | Where-Object { $_.'sc-status' -match '^5' })
    if ($ex5.Count) { Add-Finding HIGH 'IIS log' "$($ex5.Count) exploit request(s) answered 5xx - reached ASP.NET compilation but probably failed. IPs: $((($ex5 | Group-Object 'c-ip').Name) -join ', ')" }
    $ex4 = @($exploit | Where-Object { $_.'sc-status' -notmatch '^(2|5)' })
    if ($ex4.Count) {
        $ips4 = ($ex4 | Group-Object 'c-ip' | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ', '
        Add-Finding MEDIUM 'IIS log' "$($ex4.Count) exploit request(s) rejected (4xx) - probing only. First: $($ex4[0].date) $($ex4[0].time) UTC. IPs: $ips4"
    }
    $exIps = @($exploit | Where-Object { $_.'c-ip' } | ForEach-Object { $_.'c-ip' } | Select-Object -Unique)
    if ($exIps.Count) { Add-Finding INFO 'IIS log' ("Exploit source IPs (search firewall/other servers for these): " + ($exIps -join ', ')) }

    foreach ($grp in ($iocHits | Where-Object { $_.Reason -notlike 'NemesIIS*' } | Group-Object Reason)) {
        $ok  = @($grp.Group | Where-Object { $_.'sc-status' -match '^(2|3)' })
        $err = @($grp.Group | Where-Object { $_.'sc-status' -match '^5' })
        $ips = ($grp.Group | Group-Object 'c-ip' | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ', '
        $first = ($grp.Group | Select-Object -First 1); $firstT = "$($first.date) $($first.time)"
        $detail = "$($grp.Count) request(s) [$($grp.Name)]: $($ok.Count) answered 2xx/3xx, $($err.Count) answered 5xx. First: $firstT UTC. Top client IPs: $ips"
        if ($grp.Name -like 'hit-on-suspect-file*' -and $ok.Count) { Add-Finding CRITICAL 'IIS log' $detail }
        elseif ($grp.Name -eq 'ioc-ip') { Add-Finding $(if ($ok.Count) { 'CRITICAL' } else { 'HIGH' }) 'IOC network' ("Requests from Huntress NemesIIS IOC IPs - " + $detail) }
        elseif ($grp.Name -eq 'command-in-request' -and $ok.Count) { Add-Finding HIGH 'IIS log' $detail }
        else { Add-Finding MEDIUM 'IIS log' $detail }
    }
    if (-not $iocHits.Count -and $logFiles) { Add-Finding INFO 'IIS log' "No exploit-pattern requests in $($logFiles.Count) log file(s)." }

    # HTTPERR (HTTP.sys) - iis2bleed is an HTTP.sys bug; malformed requests land here
    $heDir = "$env:windir\System32\LogFiles\HTTPERR"
    $heFiles = @(Get-ChildItem $heDir -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since })
    $heRows = New-Object System.Collections.Generic.List[object]
    foreach ($hf in $heFiles) {
        $fields = $null; $sr = $null
        try {
            $sr = Open-SharedReader $hf.FullName
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(9).Trim().Split(' '); continue }
                if ($line.StartsWith('#') -or -not $fields) { continue }
                $v = $line.Split(' ')
                $o = @{}; for ($k = 0; $k -lt [Math]::Min($fields.Count, $v.Count); $k++) { $o[$fields[$k]] = $v[$k] }
                $heRows.Add([pscustomobject]@{ Date=$o['date']; Time=$o['time']; ClientIP=$o['c-ip']; Method=$o['cs-method']; Uri=$o['cs-uri']; Status=$o['sc-status']; Reason=$o['s-reason'] })
            }
        } catch {} finally { if ($sr) { $sr.Close() } }
    }
    $heRows | Export-Csv (Join-Path $OutputPath 'httperr_rows.csv') -NoTypeInformation
    if ($heRows.Count) {
        $byReason = ($heRows | Group-Object Reason | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
        $byIp = ($heRows | Where-Object { $_.Reason -notmatch 'Timer_|Connection_' } | Group-Object ClientIP | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$($_.Name)($($_.Count))" }) -join ', '
        Add-Finding INFO 'HTTPERR' "$($heRows.Count) HTTP.sys errors in window. Reasons: $byReason. Top IPs (excluding timeouts): $byIp"
        $nemesHE = @($heRows | Where-Object { $NemesUriRegex.IsMatch([string]$_.Uri) })
        if ($nemesHE.Count) { Add-Finding MEDIUM 'HTTPERR' "$($nemesHE.Count) HTTP.sys-rejected requests with NemesIIS-style URIs (blocked before ASP.NET = probe only)" }
        $malformed = @($heRows | Where-Object { $_.Reason -match '^(BadRequest|Header|Hostname|Verb|URL|FieldLength|RequestLength|Invalid_CR/LF)$' })
        if ($malformed.Count -gt 50) { Add-Finding MEDIUM 'HTTPERR' "$($malformed.Count) malformed-request rejections - possible HTTP.sys (iis2bleed) probing. A memory-disclosure bug leaves no trace on disk: if it was reachable, assume keys/secrets in memory were exposed and rotate them." }
    }
}

# ---------------------------------------------------------------------------
Write-Section '7. Process creation history (4688 / Sysmon)'
$auditCmd = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -ErrorAction SilentlyContinue).ProcessCreationIncludeCmdLine_Enabled
$procEvents = New-Object System.Collections.Generic.List[object]
foreach ($e in (Get-EventsSafe @{ LogName='Security'; Id=4688; StartTime=$Since })) {
    $d = Get-EvtData $e
    $procEvents.Add([pscustomobject]@{ Time=$e.TimeCreated; Source='4688'; Image=$d.NewProcessName; Parent=$d.ParentProcessName; CommandLine=$d.CommandLine; User="$($d.SubjectDomainName)\$($d.SubjectUserName)" })
}
$sysmonPresent = $false
foreach ($e in (Get-EventsSafe @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=1; StartTime=$Since })) {
    $sysmonPresent = $true
    $d = Get-EvtData $e
    $procEvents.Add([pscustomobject]@{ Time=$e.TimeCreated; Source='Sysmon1'; Image=$d.Image; Parent=$d.ParentImage; CommandLine=$d.CommandLine; User=$d.User })
}
if (-not ($procEvents | Where-Object Source -eq '4688')) { $BlindSpots.Add('No Security 4688 (process creation) events in window: process auditing is off or the log rolled over. Command execution from w3wp cannot be ruled out from this host - use Huntress process telemetry.') }
elseif (-not $auditCmd) { $BlindSpots.Add('4688 command-line logging is disabled: process names visible, arguments not.') }
$oldestSec = $null
try { $oldestSec = (Get-WinEvent -LogName Security -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch {}
if ($oldestSec -and $oldestSec -gt $Since) { $BlindSpots.Add("Security log only goes back to $oldestSec (window starts $Since).") }

$w3Children = @($procEvents | Where-Object { $_.Parent -match '(?i)\\w3wp\.exe$' })
$w3Children | Export-Csv (Join-Path $OutputPath 'w3wp_child_processes.csv') -NoTypeInformation
# Exploit check commands (echo a marker, whoami, hostname, ver, set /a arithmetic) prove code ran but
# do nothing else; anything beyond them is post-exploitation.
$ProbeOnlyRegex = '(?i)^\s*("?[a-z]:\\windows\\system32\\)?(cmd(\.exe)?"?\s+/c\s+)?((echo\s+[^&|>]*|whoami(\.exe)?(\s+/\w+)?|hostname(\.exe)?|ver|set\s+/a\s+[\d+\-* ]+)\s*(&&?|$)\s*)+$'
foreach ($c in $w3Children) {
    $leaf = [IO.Path]::GetFileName([string]$c.Image).ToLower()
    if ($BenignW3wpChildren -contains $leaf) { continue }
    if ($leaf -in 'whoami.exe','hostname.exe' -or ([string]$c.CommandLine -match $ProbeOnlyRegex)) {
        Add-Finding CRITICAL 'Exploit: command execution' "w3wp.exe ran exploit-check command $($c.Image) as $($c.User)" $c.CommandLine $c.Time
    } else {
        $sev = if ($c.Image -match $ReconChildren) { 'CRITICAL' } else { 'HIGH' }
        Add-Finding $sev 'w3wp child' "w3wp.exe spawned $($c.Image) as $($c.User)" $c.CommandLine $c.Time
    }
}
# Huntress: every request that reaches the compiler makes w3wp start vbc.exe twice.
$compiles = @($w3Children | Where-Object { $_.Image -match '(?i)\\(csc|vbc)\.exe$' })
if ($compiles.Count) {
    $byHour = ($compiles | Group-Object { ([datetime]$_.Time).ToString('MM-dd HH:00') } | Sort-Object Name | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', '
    Add-Finding INFO 'w3wp child' "$($compiles.Count) compiler (csc/vbc) runs from w3wp in window by hour: $byHour. Pairs of vbc.exe at the times of NemesIIS log hits = payload compiled."
}

# File-access auditing of the NemesIIS carrier page (only present if a SACL was set on it)
foreach ($e in (Get-EventsSafe @{ LogName='Security'; Id=4663; StartTime=$Since })) {
    $d = Get-EvtData $e
    if ($d.ObjectName -match '(?i)aspnet_webadmin.*\\default\.aspx|ASP\.NETWebAdminFiles\\default\.aspx' -and $d.ProcessName -match '(?i)\\w3wp\.exe$') {
        Add-Finding CRITICAL 'Exploit: code ran' "w3wp.exe read the NemesIIS carrier page $($d.ObjectName)" "AccessList $($d.AccessList)" $e.TimeCreated
    }
}

# Sysmon network / DNS events against the IOC list
if ($IocIPs.Count -or $IocDomains.Count) {
    foreach ($e in (Get-EventsSafe @{ LogName='Microsoft-Windows-Sysmon/Operational'; Id=3,22; StartTime=$Since })) {
        $d = Get-EvtData $e
        if ($e.Id -eq 3 -and $IocIPs.ContainsKey([string]$d.DestinationIp)) { Add-Finding CRITICAL 'IOC network' "Connection to NemesIIS IOC $($d.DestinationIp):$($d.DestinationPort) by $($d.Image)" $IocIPs[[string]$d.DestinationIp] $e.TimeCreated }
        if ($e.Id -eq 22) { $q = ([string]$d.QueryName).ToLower(); foreach ($dom in $IocDomains.Keys) { if ($q -eq $dom -or $q.EndsWith(".$dom")) { Add-Finding CRITICAL 'IOC network' "DNS lookup of NemesIIS IOC domain $q by $($d.Image)" '' $e.TimeCreated } } }
    }
}

foreach ($p in $procEvents) {
    $cl = "$($p.Image) $($p.CommandLine)"
    $leafP = [IO.Path]::GetFileName([string]$p.Image).ToLower()
    if ($cl -match $LsassRegex) { Add-Finding CRITICAL 'Credential theft' "LSASS/hive dump pattern: $($p.Image)" $p.CommandLine $p.Time }
    elseif ($IocNames.ContainsKey($leafP)) { Add-Finding CRITICAL 'IOC file' "Execution of NemesIIS IOC file $($p.Image) (parent $($p.Parent))" $p.CommandLine $p.Time }
    elseif ($cl -match $NemesCmdRegex -and [string]$p.CommandLine -notmatch $ProbeOnlyRegex) { Add-Finding CRITICAL 'Post-exploitation' "NemesIIS post-exploitation command pattern: $($p.Image) (parent $($p.Parent))" $p.CommandLine $p.Time }
    elseif ($ToolNameRegex.IsMatch($cl)) { Add-Finding CRITICAL 'Attack tool' "Execution of known tool: $($p.Image) (parent $($p.Parent))" $p.CommandLine $p.Time }
    elseif ($p.User -match '(?i)^IIS APPPOOL\\' -and $p.Image -match $ReconChildren -and $p.Parent -notmatch '(?i)\\w3wp\.exe$') {
        Add-Finding HIGH 'App pool activity' "Process run under app pool identity: $($p.Image) (parent $($p.Parent))" $p.CommandLine $p.Time
    }
    elseif ($cl -match '(?i)(-enc(odedcommand)?\s|frombase64string|downloadstring|iex\s*\(|invoke-expression|net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators\s+\S+\s+/add|certutil.*-urlcache|bitsadmin.*/transfer)') {
        Add-Finding HIGH 'Suspicious command' "$($p.Image) (parent $($p.Parent))" $p.CommandLine $p.Time
    }
}
$procEvents | Sort-Object Time | Export-Csv (Join-Path $OutputPath 'process_creation_all.csv') -NoTypeInformation

# Prefetch (off by default on Server, but check)
$pf = @(Get-ChildItem "$env:windir\Prefetch" -Filter '*.pf' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $Since -and $ToolNameRegex.IsMatch($_.Name) })
foreach ($x in $pf) { Add-Finding CRITICAL 'Prefetch' "Prefetch shows execution of $($x.Name)" '' $x.LastWriteTime }

# ---------------------------------------------------------------------------
Write-Section '8. Running processes'
$procs = @(Get-CimInstance Win32_Process)
$byPid = @{}; foreach ($p in $procs) { $byPid[[int]$p.ProcessId] = $p }
foreach ($p in $procs) {
    $par = $byPid[[int]$p.ParentProcessId]
    if ($par -and $par.Name -ieq 'w3wp.exe' -and ($BenignW3wpChildren -notcontains $p.Name.ToLower())) {
        Add-Finding CRITICAL 'Live process' "Running child of w3wp.exe: $($p.Name) PID $($p.ProcessId)" $p.CommandLine
    }
    if ($ToolNameRegex.IsMatch("$($p.Name) $($p.ExecutablePath) $($p.CommandLine)")) {
        Add-Finding CRITICAL 'Live process' "Known tool/miner running: $($p.Name) PID $($p.ProcessId) $($p.ExecutablePath)" $p.CommandLine
    }
    if ($p.ExecutablePath -match '(?i)\\(Windows\\Temp|Users\\Public|PerfLogs|ProgramData\\[^\\]+\.exe|AppData\\Local\\Temp|inetpub)\\') {
        Add-Finding HIGH 'Live process' "Process running from staging path: $($p.ExecutablePath) PID $($p.ProcessId)" $p.CommandLine
    }
}
$procs | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Export-Csv (Join-Path $OutputPath 'processes_now.csv') -NoTypeInformation
foreach ($p in $procs) {
    if ($p.Name -and $IocNames.ContainsKey($p.Name.ToLower())) { Add-Finding CRITICAL 'IOC file' "NemesIIS IOC process running: $($p.Name) PID $($p.ProcessId) $($p.ExecutablePath)" $p.CommandLine }
    elseif ($p.ExecutablePath -and ($IocPaths | Where-Object { $p.ExecutablePath -like "$_*" })) { Add-Finding CRITICAL 'IOC file' "Process running from NemesIIS IOC path: $($p.ExecutablePath) PID $($p.ProcessId)" $p.CommandLine }
}
try {
    $conns = @(Get-NetTCPConnection -State Established, Listen -ErrorAction Stop |
        Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess, @{n='Process';e={ $byPid[[int]$_.OwningProcess].Name }})
    $conns | Export-Csv (Join-Path $OutputPath 'netconnections_now.csv') -NoTypeInformation
    foreach ($c in $conns) { if ($IocIPs.ContainsKey([string]$c.RemoteAddress)) { Add-Finding CRITICAL 'IOC network' "Live connection to NemesIIS IOC $($c.RemoteAddress):$($c.RemotePort) by $($c.Process)" $IocIPs[[string]$c.RemoteAddress] } }
} catch {}
try {
    $dns = @(Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, Data)
    $dns | Export-Csv (Join-Path $OutputPath 'dnscache_now.csv') -NoTypeInformation
    foreach ($r in $dns) {
        $en = ([string]$r.Entry).ToLower()
        foreach ($dom in $IocDomains.Keys) { if ($en -eq $dom -or $en.EndsWith(".$dom")) { Add-Finding CRITICAL 'IOC network' "DNS cache holds NemesIIS IOC domain $en -> $($r.Data)" } }
        if ($IocIPs.ContainsKey([string]$r.Data)) { Add-Finding CRITICAL 'IOC network' "DNS cache resolves $en to NemesIIS IOC IP $($r.Data)" }
    }
} catch {}

# ---------------------------------------------------------------------------
Write-Section '9. Persistence and accounts'
# Accounts
foreach ($e in (Get-EventsSafe @{ LogName='Security'; Id=4720,4722,4724,4728,4732,4738,4756; StartTime=$Since })) {
    $d = Get-EvtData $e
    $what = switch ($e.Id) { 4720{'User created'} 4722{'User enabled'} 4724{'Password reset'} 4728{'Added to global group'} 4732{'Added to local group'} 4738{'User changed'} 4756{'Added to universal group'} }
    $sev = if ($e.Id -in 4720,4732,4728,4756) { 'CRITICAL' } else { 'HIGH' }
    Add-Finding $sev 'Accounts' "$what - target $($d.TargetDomainName)\$($d.TargetUserName) member $($d.MemberName) by $($d.SubjectDomainName)\$($d.SubjectUserName)" '' $e.TimeCreated
}
try {
    $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
    Add-Finding INFO 'Accounts' ("Local Administrators: " + (($admins | ForEach-Object Name) -join ', '))
    Get-LocalUser | Where-Object { $_.Enabled } | ForEach-Object {
        if ($_.PasswordLastSet -and $_.PasswordLastSet -ge $Since) { Add-Finding HIGH 'Accounts' "Local user '$($_.Name)' password set $($_.PasswordLastSet) (in window)" }
    }
} catch {}

# Services
foreach ($e in (Get-EventsSafe @{ LogName='System'; Id=7045; StartTime=$Since })) {
    $d = Get-EvtData $e
    $sev = if ("$($d.ImagePath)" -match '(?i)(cmd|powershell|\\temp\\|\\users\\public|\\programdata\\|\\inetpub\\|comspec|%comspec%|\.bat|\.ps1|rundll32|mshta)') { 'CRITICAL' } else { 'HIGH' }
    Add-Finding $sev 'Service installed' "$($d.ServiceName) -> $($d.ImagePath) (start $($d.StartType), account $($d.AccountName))" '' $e.TimeCreated
}
Get-CimInstance Win32_Service | Where-Object { $_.PathName -match '(?i)(\\Windows\\Temp|\\Users\\Public|\\PerfLogs|\\AppData\\|\\inetpub\\|powershell|cmd\.exe /c)' } | ForEach-Object {
    Add-Finding HIGH 'Service' "Service '$($_.Name)' runs from suspicious path: $($_.PathName)"
}

# Scheduled tasks
foreach ($e in (Get-EventsSafe @{ LogName='Security'; Id=4698; StartTime=$Since })) {
    $d = Get-EvtData $e
    Add-Finding HIGH 'Scheduled task' "Task created: $($d.TaskName) by $($d.SubjectUserName)" '' $e.TimeCreated
}
$taskOut = @()
foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) {
    $acts = ($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; '
    $reg = $null; try { if ($t.Date) { $reg = [datetime]$t.Date } } catch {}
    $taskOut += [pscustomobject]@{ Path=$t.TaskPath; Name=$t.TaskName; Author=$t.Author; Date=$t.Date; Principal=$t.Principal.UserId; Actions=$acts }
    if ($t.TaskPath -notlike '\Microsoft\*') {
        if ($acts -match '(?i)(powershell|cmd(\.exe)?\s*/c|mshta|rundll32|regsvr32|wscript|cscript|certutil|bitsadmin|\\temp\\|\\users\\public|\\programdata\\[^\\]+\.(exe|ps1|bat)|\\inetpub\\|frombase64)' -or $ToolNameRegex.IsMatch($acts)) {
            Add-Finding HIGH 'Scheduled task' "Non-Microsoft task with suspicious action: $($t.TaskPath)$($t.TaskName)" $acts
        } elseif ($reg -and $reg -ge $Since) {
            Add-Finding MEDIUM 'Scheduled task' "Non-Microsoft task registered in window: $($t.TaskPath)$($t.TaskName)" $acts
        }
    }
}
$taskOut | Export-Csv (Join-Path $OutputPath 'scheduled_tasks.csv') -NoTypeInformation

# Run keys
$runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | ForEach-Object { $runKeys += "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" }
foreach ($rk in $runKeys) {
    $props = Get-ItemProperty $rk -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($pr in $props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
        $v = "$($pr.Value)"
        $sev = if ($v -match '(?i)(powershell|cmd(\.exe)?\s|mshta|rundll32|regsvr32|\\temp\\|\\users\\public|\\programdata\\[^\\]+\.(exe|bat|ps1)|frombase64)' -or $ToolNameRegex.IsMatch($v)) { 'HIGH' }
               elseif ($v -match '(?i)\\appdata\\') { 'MEDIUM' } else { 'INFO' }
        Add-Finding $sev 'Run key' "$rk : $($pr.Name)" "$($pr.Value)"
    }
}
# Winlogon / IFEO debugger hijacks
$wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
if ($wl.Userinit -and $wl.Userinit -notmatch '(?i)^C:\\Windows\\system32\\userinit\.exe,?$') { Add-Finding CRITICAL 'Winlogon' "Userinit modified: $($wl.Userinit)" }
if ($wl.Shell -and $wl.Shell -notmatch '(?i)^explorer\.exe$') { Add-Finding CRITICAL 'Winlogon' "Shell modified: $($wl.Shell)" }
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
    $dbg = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Debugger
    if ($dbg) { Add-Finding CRITICAL 'IFEO' "Debugger hijack on $($_.PSChildName): $dbg" }
}
# WMI event subscriptions
try {
    $cons = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction Stop)
    foreach ($c in $cons) {
        if ($c.Name -eq 'SCM Event Log Consumer') { continue }
        Add-Finding HIGH 'WMI persistence' "WMI consumer '$($c.Name)' ($($c.CimClass.CimClassName))" "$($c.CommandLineTemplate) $($c.ScriptText)"
    }
} catch {}

# ---------------------------------------------------------------------------
Write-Section '10. Defender, log tampering, PowerShell'
foreach ($e in (Get-EventsSafe @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1006,1007,1015; StartTime=$Since })) {
    $d = Get-EvtData $e
    Add-Finding HIGH 'Defender' "Detection ($($e.Id)): $($d.'Threat Name') at $($d.Path) process $($d.'Process Name')" $d.'Action Name' $e.TimeCreated
}
foreach ($e in (Get-EventsSafe @{ LogName='Microsoft-Windows-Windows Defender/Operational'; Id=5001,5007,5010,5012; StartTime=$Since })) {
    $msg = $e.Message
    if ($e.Id -ne 5007 -or $msg -match '(?i)Exclusions|DisableRealtime|DisableBehavior|TamperProtection') {
        Add-Finding HIGH 'Defender' "Defender protection/config change ($($e.Id))" (($msg -split "`n" | Select-Object -First 6) -join ' ') $e.TimeCreated
    }
}
try {
    $mp = Get-MpPreference -ErrorAction Stop
    $ex = @($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch '^N/A' }
    if ($ex) { Add-Finding MEDIUM 'Defender' ("Current exclusions: " + ($ex -join '; ') + " - confirm each is intentional") }
} catch {}
# Exclusions straight from the registry (works when Get-MpPreference hides them)
foreach ($k in 'Paths','Processes','Extensions') {
    $props = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\$k" -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($n in ($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object Name)) {
        $isIoc = ($IocPaths | Where-Object { $n -like "$_*" }) -or $IocNames.ContainsKey(([IO.Path]::GetFileName($n)).ToLower()) -or $n -match '(?i)^C:\\(Windows\\Temp|ProgramData\\[^\\]+|Users\\Public)\\?$'
        $sev = if ($isIoc) { 'CRITICAL' } else { 'INFO' }
        $cat = if ($isIoc) { 'Post-exploitation' } else { 'Defender' }
        Add-Finding $sev $cat "Defender exclusion ($k): $n$(if ($isIoc) { ' - matches NemesIIS miner pattern (Huntress saw C:\ProgramData\netsvc excluded)' })"
    }
}
foreach ($e in (Get-EventsSafe @{ LogName='Security'; Id=1102; StartTime=$Since })) { Add-Finding CRITICAL 'Log tampering' 'Security log was cleared' '' $e.TimeCreated }
foreach ($e in (Get-EventsSafe @{ LogName='System'; Id=104; StartTime=$Since })) { Add-Finding CRITICAL 'Log tampering' "Event log cleared: $(($e.Message -split "`n")[0])" '' $e.TimeCreated }
$psBlocks = New-Object System.Collections.Generic.List[object]
# Warning-level 4104 = PowerShell's own "suspicious script block" verdict.
foreach ($e in (Get-EventsSafe @{ LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104; Level=3; StartTime=$Since })) {
    $d = Get-EvtData $e
    $sbt = [string]$d.ScriptBlockText
    $psBlocks.Add([pscustomobject]@{ Time=$e.TimeCreated; Path=$d.Path; User=$e.UserId; Text=($sbt.Substring(0, [Math]::Min(2000, $sbt.Length))) })
}
$psBlocks | Export-Csv (Join-Path $OutputPath 'powershell_scriptblocks.csv') -NoTypeInformation
if ($psBlocks.Count) {
    $byPath = ($psBlocks | Group-Object Path | Sort-Object Count -Descending | Select-Object -First 8 | ForEach-Object { "$(if ($_.Name) { $_.Name } else { '<interactive/encoded>' })($($_.Count))" }) -join ', '
    $noPath = @($psBlocks | Where-Object { -not $_.Path }).Count
    $sev = if ($noPath) { 'HIGH' } else { 'MEDIUM' }
    Add-Finding $sev 'PowerShell' "$($psBlocks.Count) script block(s) PowerShell itself flagged as suspicious; $noPath with no script file (interactive / -EncodedCommand). By source: $byPath. Review powershell_scriptblocks.csv - RMM/EDR agents also trigger this."
}

# ---------------------------------------------------------------------------
Write-Section '11. Dropped-tool sweep of staging folders'
$sweepDirs = @("$env:windir\Temp","$env:SystemDrive\Users\Public","$env:SystemDrive\PerfLogs","$env:ProgramData","$env:windir\Tasks","$env:windir\Tracing","$env:windir\System32\spool\drivers\color","$env:SystemDrive\inetpub","$env:windir\System32\config\systemprofile\AppData","$env:SystemDrive\`$Recycle.Bin")
Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { $sweepDirs += (Join-Path $_.FullName 'AppData\Local\Temp'); $sweepDirs += (Join-Path $_.FullName 'Downloads') }
$dropExt = '.exe','.dll','.ps1','.bat','.cmd','.vbs','.js','.jse','.hta','.scr','.sys','.zip','.7z','.rar','.aspx','.ashx','.json','.gz','.tmp',''
$hashExt = '.exe','.dll','.ps1','.bat','.cmd','.vbs','.aspx','.ashx','.json','.gz',''
$dropped = New-Object System.Collections.Generic.List[object]
$unsignedExe = New-Object System.Collections.Generic.List[object]
foreach ($sd in ($sweepDirs | Where-Object { Test-Path $_ -ErrorAction SilentlyContinue } | Select-Object -Unique)) {
    Get-FilesSafe $sd |
        Where-Object { ($_.CreationTime -ge $Since -or $_.LastWriteTime -ge $Since) -and ($dropExt -contains $_.Extension.ToLower() -or $IocNames.ContainsKey($_.Name.ToLower())) -and $_.FullName -notmatch '(?i)\\ProgramData\\(Microsoft\\Windows Defender|Microsoft\\Windows\\WER|Package Cache|Microsoft\\Windows\\Start Menu|Huntress)' } |
        ForEach-Object {
            $ext = $_.Extension.ToLower()
            $sig = $null
            if ($ext -in '.exe','.dll','.scr','.sys') { $sig = Get-AuthenticodeSignature $_.FullName -ErrorAction SilentlyContinue }
            $h = $null
            if ($IocHashes.Count -and $hashExt -contains $ext -and $_.Length -le 50MB -and -not ($sig -and $sig.Status -eq 'Valid')) { $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash }
            $o = [pscustomobject]@{ Path=$_.FullName; Created=$_.CreationTime; Modified=$_.LastWriteTime; Size=$_.Length; SHA256=$h; Signature=$(if ($sig) { $sig.Status } else { '' }); Signer=$(if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }) }
            if ($ext -ne '.tmp' -and $ext -ne '') { $dropped.Add($o) }
            if ($h -and $IocHashes.ContainsKey($h)) { Add-Finding CRITICAL 'IOC file' "Known NemesIIS malware hash: $($_.FullName) = $($IocHashes[$h])" $h $_.CreationTime }
            elseif ($IocNames.ContainsKey($_.Name.ToLower())) { Add-Finding CRITICAL 'IOC file' "NemesIIS IOC file name: $($_.FullName) ($($IocNames[$_.Name.ToLower()]))" "SHA256 $h" $_.CreationTime }
            elseif ($ToolNameRegex.IsMatch($_.Name)) { Add-Finding CRITICAL 'Dropped tool' "Known attack tool name: $($_.FullName)" "signature $($o.Signature)" $_.CreationTime }
            elseif ($ext -in '.exe','.scr','.sys' -and $sig -and $sig.Status -ne 'Valid') { $unsignedExe.Add($o) }
        }
}

# NemesIIS loader artifacts (Huntress): command output files and IOC paths
$outFiles = @(Get-ChildItem "$env:windir\Temp" -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(o_[a-z0-9]{6}\.txt|KB\d+\.tmp)$' })
foreach ($of in $outFiles) {
    $txt = ''; try { $txt = ([IO.File]::ReadAllText($of.FullName) -replace '\s+', ' ').Trim() } catch {}
    $cat = if ($txt -match '(?i)^[^\s]+\\[^\s]+$|^iis apppool\\\S+$|^nt authority\\\S+$') { 'Exploit: command execution' } else { 'Post-exploitation' }
    Add-Finding CRITICAL $cat "NemesIIS command-output file $($of.FullName) (created $($of.CreationTime)) - shows what the attacker's command returned" $txt.Substring(0, [Math]::Min(400, $txt.Length)) $of.CreationTime
}
foreach ($ip in $IocPaths) {
    if (Test-Path -LiteralPath $ip) {
        $it = Get-Item -LiteralPath $ip -Force
        Add-Finding CRITICAL 'IOC file' "NemesIIS IOC path exists: $ip (created $($it.CreationTime))" '' $it.CreationTime
    }
}
foreach ($u in ($unsignedExe | Sort-Object Created | Select-Object -First 25)) { Add-Finding HIGH 'Dropped binary' "Unsigned executable in staging folder: $($u.Path)" '' $u.Created }
if ($unsignedExe.Count -gt 25) { Add-Finding HIGH 'Dropped binary' "$($unsignedExe.Count - 25) more unsigned executables - see staging_files_recent.csv (Signature column)" }
$dropped | Sort-Object Created | Export-Csv (Join-Path $OutputPath 'staging_files_recent.csv') -NoTypeInformation
Add-Finding INFO 'Dropped files' "$($dropped.Count) executable/script/archive file(s) created in staging folders in window (review staging_files_recent.csv)."

# ---------------------------------------------------------------------------
# Verdict
$Findings | Sort-Object @{e={ @{CRITICAL=0;HIGH=1;MEDIUM=2;INFO=3}[$_.Severity] }}, Time | Export-Csv (Join-Path $OutputPath 'findings.csv') -NoTypeInformation
$crit = @($Findings | Where-Object Severity -eq 'CRITICAL')
$high = @($Findings | Where-Object Severity -eq 'HIGH' | Where-Object Category -ne 'Patch')
$med  = @($Findings | Where-Object Severity -eq 'MEDIUM')

# Exploit-confirmation findings (payload ran, check commands like whoami) vs. anything the attacker did after
$critPost = @($crit | Where-Object { $_.Category -notlike 'Exploit*' })
if ($critPost.Count) {
    $verdict = 'COMPROMISED - post-exploitation indicators found (tools, persistence, credential access, IOC files or network, shells). Rebuild from clean media, do not clean in place. Rotate every credential and key this server held or touched.'
} elseif ($crit.Count) {
    $verdict = 'EXPLOITED - attacker code ran (exploit payloads and/or check commands such as whoami), but no post-exploitation activity was found on disk or in the logs this host keeps. Confirm with EDR process telemetry for the whole exploit window. If the EDR shows nothing beyond the check commands and there are no blind spots: patch, remove internet exposure, rotate machineKeys and app secrets, and record as contained. Otherwise rebuild.'
} elseif ($high.Count) {
    $verdict = 'SUSPICIOUS - indicators need human review before deciding. Review the HIGH items; if any is confirmed malicious, rebuild.'
} elseif ($med.Count) {
    $verdict = 'PROBED - exploitation attempts / scanning seen, no evidence of execution found. Patch, rotate keys, and keep monitoring. Check the blind spots first.'
} else {
    $verdict = 'NO INDICATORS FOUND in the examined window. Check the blind spots before calling it clean.'
}

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine("IIS COMPROMISE TRIAGE - $Host_")
[void]$sb.AppendLine("Run: $(Get-Date)   Window since: $Since   Elevated: $isAdmin")
[void]$sb.AppendLine("CVE-2026-142748 (NemesIIS) / CVE-2026-145705 (iis2bleed)")
[void]$sb.AppendLine('')
[void]$sb.AppendLine("VERDICT: $verdict")
[void]$sb.AppendLine("Counts: CRITICAL=$($crit.Count) HIGH=$($high.Count) MEDIUM=$($med.Count)")
[void]$sb.AppendLine('')
foreach ($sev in 'CRITICAL','HIGH','MEDIUM','INFO') {
    $grp = @($Findings | Where-Object Severity -eq $sev | Sort-Object Time)
    if (-not $grp.Count) { continue }
    [void]$sb.AppendLine("---- $sev ----")
    foreach ($f in $grp) {
        $t = if ($f.Time) { "[$($f.Time)] " } else { '' }
        [void]$sb.AppendLine("$t$($f.Category): $($f.Detail)")
        if ($f.Evidence) { [void]$sb.AppendLine("      evidence: $($f.Evidence)") }
    }
    [void]$sb.AppendLine('')
}
[void]$sb.AppendLine('---- BLIND SPOTS (things this run could not see) ----')
if ($BlindSpots.Count) { $BlindSpots | Select-Object -Unique | ForEach-Object { [void]$sb.AppendLine("- $_") } } else { [void]$sb.AppendLine('- none detected') }
[void]$sb.AppendLine('- iis2bleed is a memory read: it leaves no artifact on disk. If the server was unpatched and reachable, assume machine keys, connection strings and app secrets were exposed.')
[void]$sb.AppendLine('- Fileless activity, timestomped files, and anything that happened before the window are not covered. Huntress process-tree telemetry for this host is the best complement to this report.')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('Files: findings.csv, iislog_hits.csv, w3wp_child_processes.csv, webroot_*.csv, staging_files_recent.csv, process_creation_all.csv, scheduled_tasks.csv, apppools.csv, hotfixes.csv, ...')
$sb.ToString() | Out-File (Join-Path $OutputPath 'SUMMARY.txt') -Encoding utf8

Write-Host "`n================================================================" -ForegroundColor White
$vcolor = if ($crit.Count) { 'Red' } elseif ($high.Count) { 'Yellow' } elseif ($med.Count) { 'Cyan' } else { 'Green' }
Write-Host "VERDICT: $verdict" -ForegroundColor $vcolor
Write-Host "CRITICAL=$($crit.Count) HIGH=$($high.Count) MEDIUM=$($med.Count)   Report: $(Join-Path $OutputPath 'SUMMARY.txt')"
if ($BlindSpots.Count) { Write-Host "Blind spots: $($BlindSpots.Count) - read them in SUMMARY.txt before deciding." -ForegroundColor Yellow }
