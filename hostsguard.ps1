<#
.SYNOPSIS
    hostsguard - Read-only auditor for the OS hosts file (detects duplicate domains, malformed lines, invalid IPs, and non-loopback overrides).
#>
[CmdletBinding()]
param(
    [string]$HostsPath = $(if ($env:OS -eq 'Windows_NT' -or [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
            "$env:SystemRoot\System32\drivers\etc\hosts"
        } else {
            "/etc/hosts"
        }),
    [switch]$Json,
    [switch]$Help,
    [switch]$SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-HostsContent {
    param([string[]]$Lines)
    $seen = @{}
    $issues = @()
    $ln = 0
    foreach ($raw in $Lines) {
        $ln++
        $line = ($raw -replace '#.*$', '').Trim()
        if (-not $line) { continue }
        $parts = $line -split '\s+'
        if ($parts.Count -lt 2) {
            $issues += [PSCustomObject]@{
                severity = "ERROR"
                line     = $ln
                code     = "MALFORMED_LINE"
                message  = "[ERROR] line ${ln}: malformed entry '$line'"
            }
            continue
        }
        $ip = $parts[0]
        $parsedIp = $null
        if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$parsedIp)) {
            $issues += [PSCustomObject]@{
                severity = "ERROR"
                line     = $ln
                code     = "INVALID_IP"
                message  = "[ERROR] line ${ln}: invalid IP '$ip'"
            }
            continue
        }
        $isLoopback = [System.Net.IPAddress]::IsLoopback($parsedIp)
        for ($i = 1; $i -lt $parts.Count; $i++) {
            $hostName = $parts[$i].ToLowerInvariant()
            if ($seen.ContainsKey($hostName)) {
                $issues += [PSCustomObject]@{
                    severity = "WARN"
                    line     = $ln
                    code     = "DUPLICATE_HOST"
                    message  = "[WARN]  line ${ln}: duplicate domain '$hostName' (first at line $($seen[$hostName]))"
                }
            } else {
                $seen[$hostName] = $ln
            }
            if (-not $isLoopback -and $hostName -match '^(localhost|.*\.(local|localhost|test))$') {
                $issues += [PSCustomObject]@{
                    severity = "WARN"
                    line     = $ln
                    code     = "NON_LOOPBACK_LOCAL"
                    message  = "[WARN]  line ${ln}: local dev domain '$hostName' points to non-loopback IP $ip"
                }
            }
        }
    }
    return $issues
}

if ($Help) {
    Write-Output @"
hostsguard - read-only OS hosts file auditor

Usage:
  pwsh -File .\hostsguard.ps1 [-HostsPath <path>] [-Json] [-SelfTest] [-Help]
"@
    exit 0
}

if ($SelfTest) {
    $badSample = @(
        "# comment",
        "127.0.0.1 app.local alias.local",
        "127.0.0.1 app.local",
        "10.0.0.5 api.test localhost",
        "notanip bad.local",
        "127.0.0.1"
    )
    $res = @(Test-HostsContent -Lines $badSample)
    if ($res.Count -ne 5) {
        throw "Expected 5 issues (dup, 2x non-loopback, invalid IP, malformed), got $($res.Count): $($res.message -join '; ')"
    }

    $cleanSample = @("# valid entries", "127.0.0.1 localhost", "::1 localhost6 ip6-localhost")
    $cleanRes = @(Test-HostsContent -Lines $cleanSample)
    if ($cleanRes.Count -ne 0) {
        throw "Expected 0 issues for clean hosts sample, got $($cleanRes.Count)"
    }

    Write-Output "ALL hostsguard SELF-TESTS PASSED (5/5)."
    exit 0
}

if (-not (Test-Path -LiteralPath $HostsPath -PathType Leaf)) {
    [Console]::Error.WriteLine("hostsguard: file not found: $HostsPath")
    exit 2
}

$issues = @(Test-HostsContent -Lines (Get-Content -LiteralPath $HostsPath))
if ($Json) {
    @{
        hostsPath  = $HostsPath
        issueCount = $issues.Count
        issues     = $issues
    } | ConvertTo-Json -Depth 4 | Write-Output
    exit ($(if ($issues.Count -eq 0) { 0 } else { 1 }))
}

if ($issues.Count -eq 0) {
    Write-Output "hostsguard: OK ($HostsPath)"
    exit 0
}
$issues | ForEach-Object { Write-Output $_.message }
exit 1
