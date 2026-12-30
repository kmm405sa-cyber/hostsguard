# hostsguard (PowerShell)

Read-only hosts-file auditor (compatible with PowerShell 7+ and Windows PowerShell 5.1). Flags malformed entries, invalid IPs, duplicate domains, and `localhost` / `*.local` / `*.localhost` / `*.test` domains redirected to non-loopback IPs.

![hostsguard live demo](docs/demo.png)

## Tutorial

### 1. Audit your OS hosts file safely (read-only)
```powershell
pwsh -File .\hostsguard.ps1
```

### 2. Audit a custom hosts file or export JSON
```powershell
pwsh -File .\hostsguard.ps1 -HostsPath .\sample.hosts -Json
```

### Exit Codes
- `0`: Hosts file is clean
- `1`: One or more warnings or errors detected
- `2`: Hosts file not found

## Tests
```powershell
pwsh -File .\hostsguard.ps1 -SelfTest
```

License: MIT (2026).
