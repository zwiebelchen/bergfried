<#
.SYNOPSIS
    Bergfried domain controller agent: reports user logons to OPNsense.

.DESCRIPTION
    Part of os-bergfried-identity (https://github.com/zwiebelchen/bergfried),
    BSD-2-Clause. Works like the DC agent of FortiGate FSSO, as a plain
    PowerShell script without third-party software.

    It reads these events from the security log of this domain controller:
      4768  Kerberos TGT requested       (logon to the domain)
      4769  Kerberos service ticket      (keeps the logon alive while the user works)
      4624  logon, types 2, 3, 10, 11    (interactive, network, remote desktop, cached)
    and sends user, domain and client address over HTTPS to the OPNsense API
    (/api/bergfried/identity/ingest), to every firewall listed, so both nodes of
    a HA cluster know the logged on users. Computer accounts are skipped. The
    same user and address is sent at most once per five minutes.

    Needs Windows PowerShell 5.1 or later, runs as SYSTEM.

.EXAMPLE
    bergfried-agent.ps1 -Install -Firewall https://fw1.example.com,https://fw2.example.com -ApiKey KEY -ApiSecret SECRET
    bergfried-agent.ps1 -Test
    bergfried-agent.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][switch]$Install,
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][string[]]$Firewall,
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][string]$ApiKey,
    [Parameter(ParameterSetName = 'Install', Mandatory = $true)][string]$ApiSecret,
    [Parameter(ParameterSetName = 'Install')][switch]$SkipCertificateCheck,
    [Parameter(ParameterSetName = 'Uninstall', Mandatory = $true)][switch]$Uninstall,
    [Parameter(ParameterSetName = 'Test', Mandatory = $true)][switch]$Test,
    [Parameter(ParameterSetName = 'Run')][switch]$Run
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$AgentVersion = '1.0'
$TaskName = 'Bergfried agent'
$BaseDir = Join-Path $env:ProgramData 'Bergfried'
$ConfigFile = Join-Path $BaseDir 'agent.json'
$StateFile = Join-Path $BaseDir 'state.json'
$LogFile = Join-Path $BaseDir 'agent.log'
$ScriptCopy = Join-Path $BaseDir 'bergfried-agent.ps1'
$PollSeconds = 5
$HeartbeatSeconds = 60
$RepeatSeconds = 300
$BatchSize = 500
$MaxQueue = 20000
$BackfillMinutes = 60

function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    try {
        if ((Test-Path $LogFile) -and (Get-Item $LogFile).Length -gt 5MB) {
            Move-Item -Force $LogFile "$LogFile.1"
        }
        Add-Content -Path $LogFile -Value $line -Encoding UTF8
    } catch { }
    if ($Test -or $Install) { Write-Host $line }
}

function Protect-Secret([string]$Text) {
    Add-Type -AssemblyName System.Security
    $bytes = [Text.Encoding]::UTF8.GetBytes($Text)
    $protected = [Security.Cryptography.ProtectedData]::Protect(
        $bytes, $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Convert]::ToBase64String($protected)
}

function Unprotect-Secret([string]$Text) {
    Add-Type -AssemblyName System.Security
    $bytes = [Security.Cryptography.ProtectedData]::Unprotect(
        [Convert]::FromBase64String($Text), $null, [Security.Cryptography.DataProtectionScope]::LocalMachine)
    return [Text.Encoding]::UTF8.GetString($bytes)
}

function Read-Config {
    if (-not (Test-Path $ConfigFile)) {
        throw "not installed, configuration $ConfigFile missing"
    }
    $config = Get-Content -Raw -Path $ConfigFile | ConvertFrom-Json
    $secret = Unprotect-Secret $config.ApiSecret
    $pair = '{0}:{1}' -f $config.ApiKey, $secret
    return @{
        Firewalls = @($config.Firewalls)
        Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($pair))
        SkipCertificateCheck = [bool]$config.SkipCertificateCheck
    }
}

function Initialize-Tls([bool]$SkipCheck) {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    if ($SkipCheck) {
        if (-not ('BergfriedTrustAll' -as [type])) {
            Add-Type -TypeDefinition @'
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class BergfriedTrustAll {
    public static bool Accept(object s, X509Certificate c, X509Chain ch, SslPolicyErrors e) { return true; }
    public static void Enable() {
        ServicePointManager.ServerCertificateValidationCallback = new RemoteCertificateValidationCallback(Accept);
    }
}
'@
        }
        [BergfriedTrustAll]::Enable()
    }
}

function Get-EventField($Xml, [string]$Name) {
    foreach ($data in $Xml.Event.EventData.Data) {
        if ($data.Name -eq $Name) { return [string]$data.InnerText }
    }
    return ''
}

function Convert-LogonEvent($Record) {
    <# one event record -> logon hashtable, $null when it is no user logon #>
    $xml = [xml]$Record.ToXml()
    $id = [int]$Record.Id
    $user = Get-EventField $xml 'TargetUserName'
    $domain = Get-EventField $xml 'TargetDomainName'
    $address = Get-EventField $xml 'IpAddress'
    $workstation = ''
    if ($id -eq 4768 -or $id -eq 4769) {
        if ((Get-EventField $xml 'Status') -ne '0x0') { return $null }
        if ($id -eq 4769 -and $user -match '^(.+)@(.+)$') {
            $user = $Matches[1]
            $domain = $Matches[2]
        }
    } elseif ($id -eq 4624) {
        if (@('2', '3', '10', '11') -notcontains (Get-EventField $xml 'LogonType')) { return $null }
        $workstation = Get-EventField $xml 'WorkstationName'
    } else {
        return $null
    }
    if ($address -like '::ffff:*') { $address = $address.Substring(7) }
    if ([string]::IsNullOrEmpty($user) -or $user.EndsWith('$') -or
        @('', '-', '::1', '127.0.0.1') -contains $address) {
        return $null
    }
    return @{
        id = $id
        time = [int64](($Record.TimeCreated.ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds)
        user = $user
        domain = $domain
        ip = $address
        workstation = $workstation
        record = [int64]$Record.RecordId
    }
}

$EventFilter = '(EventID=4768 or EventID=4769 or EventID=4624)'

function Read-Events([string]$Condition, $Bookmark, [int]$Max) {
    <#
        read logon events oldest first. With a bookmark the reader starts right
        after the last event read (no scan of the whole security log, which can
        hold millions of events on a domain controller); without one the
        condition (record number or age) selects the start.
        returns @(records, bookmark)
    #>
    $xpath = "*[System[$EventFilter$Condition]]"
    $query = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery(
        'Security', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xpath)
    if ($null -ne $Bookmark) {
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query, $Bookmark)
    } else {
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader($query)
    }
    $records = New-Object System.Collections.ArrayList
    try {
        while ($records.Count -lt $Max) {
            $record = $reader.ReadEvent()
            if ($null -eq $record) { break }
            [void]$records.Add($record)
            $Bookmark = $record.Bookmark
        }
    } finally {
        $reader.Dispose()
    }
    return ,@($records, $Bookmark)
}

function Send-Batch($Config, [string]$Url, $Events) {
    $body = @{ dc = $env:COMPUTERNAME; version = $AgentVersion; events = @($Events) } | ConvertTo-Json -Depth 4 -Compress
    $uri = $Url.TrimEnd('/') + '/api/bergfried/identity/ingest'
    $answer = Invoke-RestMethod -Method Post -Uri $uri -Body ([Text.Encoding]::UTF8.GetBytes($body)) `
        -ContentType 'application/json; charset=utf-8' -Headers @{ Authorization = $Config.Authorization } `
        -UseBasicParsing -TimeoutSec 30
    if ($answer.status -ne 'ok' -and $answer.status -ne 'disabled') {
        throw "firewall answered: $($answer.status) $($answer.message)"
    }
}

function Invoke-Agent([switch]$Once) {
    $config = Read-Config
    Initialize-Tls $config.SkipCertificateCheck
    $state = @{ last = $null }
    if (Test-Path $StateFile) {
        try { $state.last = [int64](Get-Content -Raw $StateFile | ConvertFrom-Json).last } catch { }
    }
    $bookmark = $null
    $queues = @{}
    foreach ($fw in $config.Firewalls) { $queues[$fw] = New-Object System.Collections.ArrayList }
    $recent = @{}
    $lastSent = @{}
    Write-Log "agent $AgentVersion started, firewalls: $($config.Firewalls -join ', '), from record $($state.last)"

    while ($true) {
        $now = [int64](((Get-Date).ToUniversalTime() - [datetime]'1970-01-01').TotalSeconds)
        try {
            if ($null -ne $bookmark) {
                $condition = ''
            } elseif ($null -ne $state.last) {
                $condition = " and EventRecordID > $($state.last)"
            } else {
                # first start: the last hour, to know who is logged on already
                $condition = " and TimeCreated[timediff(@SystemTime) <= $($BackfillMinutes * 60000)]"
            }
            $result = Read-Events $condition $bookmark 5000
            $records = @($result[0])
            $bookmark = $result[1]
        } catch {
            Write-Log "reading the security log failed: $($_.Exception.Message)"
            $records = @()
        }
        foreach ($record in $records) {
            $state.last = [int64]$record.RecordId
            $logon = Convert-LogonEvent $record
            $record.Dispose()
            if ($null -eq $logon) { continue }
            $key = ('{0}|{1}' -f $logon.user, $logon.ip).ToLowerInvariant()
            if ($recent.ContainsKey($key) -and $logon.time - $recent[$key] -lt $RepeatSeconds) { continue }
            $recent[$key] = $logon.time
            $logon.Remove('record')
            foreach ($fw in $config.Firewalls) {
                if ($queues[$fw].Count -lt $MaxQueue) { [void]$queues[$fw].Add($logon) }
            }
        }
        if ($records.Count -gt 0) {
            @{ last = $state.last } | ConvertTo-Json | Set-Content -Path $StateFile -Encoding UTF8
        }
        foreach ($fw in $config.Firewalls) {
            $queue = $queues[$fw]
            $due = $queue.Count -gt 0 -or -not $lastSent.ContainsKey($fw) -or $now - $lastSent[$fw] -ge $HeartbeatSeconds
            if (-not $due) { continue }
            try {
                do {
                    $count = [Math]::Min($BatchSize, $queue.Count)
                    $batch = @()
                    if ($count -gt 0) { $batch = $queue.GetRange(0, $count).ToArray() }
                    Send-Batch $config $fw $batch
                    if ($count -gt 0) { $queue.RemoveRange(0, $count) }
                    if ($Once -and $count -gt 0) { Write-Log "$fw : $count logons sent" }
                } while ($queue.Count -gt 0)
                $lastSent[$fw] = $now
            } catch {
                Write-Log "$fw : $($_.Exception.Message) ($($queue.Count) logons waiting)"
            }
        }
        foreach ($key in @($recent.Keys)) {
            if ($now - $recent[$key] -gt 2 * $RepeatSeconds) { $recent.Remove($key) }
        }
        if ($Once) { return }
        Start-Sleep -Seconds $PollSeconds
    }
}

function Install-Agent {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'run as administrator'
    }
    foreach ($fw in $Firewall) {
        if ($fw -notmatch '^https://') { throw "$fw : use https://" }
    }
    New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null
    # only SYSTEM and administrators may read the configuration
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($sid)), 'FullControl',
            'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -Path $BaseDir -AclObject $acl
    @{
        Firewalls = @($Firewall | ForEach-Object { $_.TrimEnd('/') })
        ApiKey = $ApiKey
        ApiSecret = Protect-Secret $ApiSecret
        SkipCertificateCheck = [bool]$SkipCertificateCheck
    } | ConvertTo-Json | Set-Content -Path $ConfigFile -Encoding UTF8
    Copy-Item -Force -Path $PSCommandPath -Destination $ScriptCopy

    Write-Log 'testing the connection'
    $config = Read-Config
    Initialize-Tls $config.SkipCertificateCheck
    foreach ($fw in $config.Firewalls) {
        Send-Batch $config $fw @()
        Write-Log "$fw : connection ok"
    }

    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$ScriptCopy`" -Run"
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) `
        -MultipleInstances IgnoreNew
    $taskPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
        -Principal $taskPrincipal -Description 'Reports user logons to OPNsense (Bergfried)' -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Write-Log "installed, scheduled task '$TaskName' started, log: $LogFile"
}

function Uninstall-Agent {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    }
    Remove-Item -Recurse -Force -Path $BaseDir -ErrorAction SilentlyContinue
    Write-Host 'Bergfried agent removed'
}

function Test-Agent {
    <# show what would be sent for the last 15 minutes, send it once if installed #>
    $found = 0
    $result = Read-Events ' and TimeCreated[timediff(@SystemTime) <= 900000]' $null 5000
    foreach ($record in @($result[0])) {
        $logon = Convert-LogonEvent $record
        if ($null -ne $logon) {
            $found++
            if ($found -le 30) { Write-Host ('{0} {1}\{2} {3} {4}' -f $logon.id, $logon.domain, $logon.user, $logon.ip, $logon.workstation) }
        }
    }
    Write-Host "$found logons in the last 15 minutes"
    if (Test-Path $ConfigFile) { Invoke-Agent -Once }
}

switch ($PSCmdlet.ParameterSetName) {
    'Install' { Install-Agent }
    'Uninstall' { Uninstall-Agent }
    'Test' { Test-Agent }
    default {
        try {
            Invoke-Agent
        } catch {
            Write-Log "stopped: $($_.Exception.Message)"
            exit 1
        }
    }
}
