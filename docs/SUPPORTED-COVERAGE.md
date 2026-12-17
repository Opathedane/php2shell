# Supported platforms and scan coverage

**Latest public release: [v2.8.2](https://github.com/Opathedane/php2shell/releases/tag/v2.8.2).** Unreleased **v3.0.0** draft: [releases/v3.0.0.md](releases/v3.0.0.md) (do not tag until publish pass).

This page is the short coverage contract. Details and flags: [ADVANCED-USAGE.md](ADVANCED-USAGE.md). Report reading: [UNDERSTANDING-REPORTS.md](UNDERSTANDING-REPORTS.md).

## Supported runtimes for the scanner binary

| Platform | Artifact | Notes |
| --- | --- | --- |
| Windows 10 / 11 / Server 2016+ | `php2shell-windows-amd64.zip` | Primary Windows build |
| Windows Server 2012 R2 | `php2shell-windows-legacy-amd64.zip` | Go **1.20.14** legacy; see [WINDOWS-LEGACY-2012R2.md](WINDOWS-LEGACY-2012R2.md) |
| Linux amd64 / arm64 | `php2shell-linux-*.tar.gz` | Primary field target |
| macOS amd64 / arm64 | `php2shell-darwin-*.tar.gz` | Developer convenience |

## What the scanner inventories (bounded)

- PHP packages via **dpkg/apk** where available (not RPM)
- PHP binaries via PATH and well-known paths; optional `--config-root` / `--deep-root`
- Windows IIS / Apache configuration (incl. ErrorDocument / SSI / bounded `.htaccess` under DocumentRoot in v3)
- **nginx and PHP-FPM configuration** on well-known Unix paths
- Whitelisted php.ini / FPM values (session/upload, memory, OPcache JIT, MySQL charset keys — values only)
- Locale / Windows ANSI code-page observation where readable
- Optional `--php-source-root` bounded static PHP pattern analysis (off by default)
- Optional operator-supplied IR inputs (`--access-log`, `--error-log`, `--process-telemetry`, `--webroot`, `--waf-log`)

## Version and condition assessment (v3)

- Upstream minima: **8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1** (17 Dec 2026)
- Condition findings for selected critical Dec CVEs; statuses never claim exploitability or safety
- `--exposure` / `--remediation-policy` affect remediation priority text only — not exit codes

## Explicit honesty limits

| Claim you might want | What PHP2Shell actually does |
| --- | --- |
| “All PHP on the host was found” | **No** — coverage is bounded; missing evidence ≠ PHP-free |
| “This is the active HTTP-serving PHP” | **No** — `EffectiveWebRuntime` stays unverified from config/binary inventory alone |
| “nginx/FPM/Apache correlation proves patch state” | **No** — configuration correlation is never proof of active runtime or patch posture |
| “Condition observed means exploitable” | **No** — condition vocabulary never includes EXPLOITABLE/SAFE |
| “Exit 0 means patched / clean” | **No** — exit codes only describe report write / coverage completeness |
| “Vendor backport is OK” | **Only** if you verify separately |

## Out of scope

- Homebrew / arbitrary custom prefixes for nginx or FPM  
- RPM/yum/dnf package-DB inventory  
- Docker/container runtime inventory as a product feature  
- Windows nginx  
- Full Apache merge-order / IfModule simulation  
- CTI / validated PHP2Shell-specific IOC packs as a default ship item  

Design notes for nginx/FPM: [design/nginx-fpm-discovery.md](design/nginx-fpm-discovery.md).
