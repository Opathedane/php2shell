# PHP2Shell

[![Release](https://img.shields.io/github/v/release/Opathedane/php2shell?display_name=tag)](https://github.com/Opathedane/php2shell/releases/latest)
[![License](https://img.shields.io/github/license/Opathedane/php2shell)](LICENSE)
[![CI](https://github.com/Opathedane/php2shell/actions/workflows/ci.yml/badge.svg)](https://github.com/Opathedane/php2shell/actions/workflows/ci.yml)

> **Update — 17 December 2026:** **[v3.0.0](https://github.com/Opathedane/php2shell/releases/tag/v3.0.0) is out.** The scanner now assesses the **17 Dec 2026** PHP security releases (minima **8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1**), adds configuration-condition review for five critical CVEs, and writes fleet CSV **v4**. Download the new binaries from [Releases](https://github.com/Opathedane/php2shell/releases/latest) and confirm `php2shell version` prints `3.0.0`. Notes: [docs/releases/v3.0.0.md](docs/releases/v3.0.0.md).

**Defensive PHP inventory and patch-review for Windows, Linux, and macOS.**

PHP2Shell is a **read-only**, offline-friendly scanner that discovers PHP installations (and related web-server configuration), compares **observed** versions to the **December 2026** upstream security fixes (preserving October 2026 CVE IDs), optionally assesses configuration conditions for selected critical advisories, and writes a local **HTML + CSV** report pair plus a small **status JSON** for automation.

It does **not** exploit systems, execute discovered PHP binaries, upload your data, or certify that a host is patched or uncompromised.

> **Naming:** This project is the **PHP2Shell assessment tool** (a defensive scanner). It assesses advisories such as CVE-2026-109618 / CVE-2026-109619. It is **not** an exploit toolkit and is not affiliated with any similarly nicknamed vulnerability or offensive tooling.

**Latest public release: [v3.0.0](https://github.com/Opathedane/php2shell/releases/tag/v3.0.0).** Confirm `php2shell version` matches the binary you run, and verify files against `SHA256SUMS` on the [Releases](https://github.com/Opathedane/php2shell/releases/latest) page.

| Advisory | How PHP2Shell treats it |
| --- | --- |
| **Dec 17 2026 minima** | Compare observed versions to **8.6.1 / 8.5.14 / 8.4.29 / 8.3.38 / 8.2.37**. Vendor backports need your separate verification. |
| **CVE-2026-109618**, **CVE-2026-109619** | Still named on reports; Oct thresholds superseded by Dec minima for version comparison. |
| **CVE-2026-151113 / 150630 / 151070 / 128988 / 150691** | Version + configuration-condition findings (observed/partial/unresolved — never “exploitable”/“safe”). |
| **CVE-2026-115560** | Informational only from observed `php.ini` text — prefer `session.upload_progress.enabled=0`; **no fixed versions invented**. |

---

## Quick start

### 1. Download

| Platform | File |
| --- | --- |
| Windows 10 / 11 / Server 2016+ | `php2shell-windows-amd64.zip` |
| Windows Server **2012 R2** | `php2shell-windows-legacy-amd64.zip` ([notes](docs/WINDOWS-LEGACY-2012R2.md)) |
| Linux amd64 / arm64 | `php2shell-linux-amd64.tar.gz` / `php2shell-linux-arm64.tar.gz` |
| macOS amd64 / arm64 | `php2shell-darwin-amd64.tar.gz` / `php2shell-darwin-arm64.tar.gz` |

License: [Apache-2.0](LICENSE).

#### Unsigned binaries and endpoint protection

PHP2Shell release binaries are currently unsigned. Depending on your organization's security policies, Microsoft Defender, SmartScreen, or other endpoint protection solutions may warn about, block, or quarantine the executable or accompanying deployment scripts.

Download the tool from the official GitHub release and verify its SHA-256 checksum against the published `SHA256SUMS` file before use.

If endpoint protection blocks execution, investigate the specific detection first. Where appropriate, an authorized security administrator may approve a narrowly scoped, temporary allow rule for the verified release artifact, preferably using its SHA-256 hash where supported.

Avoid broad antivirus exclusions for entire directories, PowerShell, executable file extensions, or deployment environments. Do not disable endpoint protection globally.

Note that checksums provide integrity verification against the published manifest, but do not independently authenticate the publisher.

### 2. Run (interactive — do not use `--quiet` the first time)

**Windows (PowerShell)**

```powershell
.\php2shell-windows-amd64.exe doctor
.\php2shell-windows-amd64.exe scan --output-dir $env:ProgramData\PHP2Shell\Reports
```

**Linux**

```bash
chmod +x php2shell-linux-amd64
./php2shell-linux-amd64 doctor
./php2shell-linux-amd64 scan --output-dir "$HOME/.php2shell/reports"
```

**macOS**

```bash
chmod +x php2shell-darwin-arm64   # or php2shell-darwin-amd64
./php2shell-darwin-arm64 doctor
./php2shell-darwin-arm64 scan --output-dir "$HOME/.php2shell/reports"
```

### 3. Open the HTML report

Open the newest `php2shell-*.html` in a browser. Start with **Patch assessment**, then coverage / “what could not be verified.” Full guide: [Understanding reports](docs/UNDERSTANDING-REPORTS.md).

**Example report (synthetic):** open the [full interactive HTML](docs/assets/report-example-patch-assessment.html) (or click the preview).

[![PHP2Shell HTML report example — Scanner 3.0.0 (synthetic lab host old-php)](docs/assets/report-example-patch-assessment-v3.0.0.png)](docs/assets/report-example-patch-assessment.html)

*Synthetic lab data only (host label `old-php`), not a customer report. Full-page preview of the local HTML report from PHP2Shell **v3.0.0**; click the image to open the HTML file.*

**Automation:** add `--quiet` so progress is suppressed; errors and the status line still go to stderr, and `.status.json` remains machine-readable.

---

## What you get

| Output | Purpose |
| --- | --- |
| **HTML** | Human-readable assessment for a single host |
| **CSV** | Same scan for fleet rollup (`php2shell rollup`) |
| **status JSON** | Small machine-readable completion / path metadata for Intune, GPO, scripts |

| Exit code | Meaning |
| --- | --- |
| **0** | HTML+CSV written |
| **1** | Fatal (reports often missing) |
| **2** | HTML+CSV written, coverage incomplete — **still collect** |

Exit **0 is not a security clearance.** Details: [EXIT-CODES-AND-DEPLOYMENT.md](docs/EXIT-CODES-AND-DEPLOYMENT.md).

---

## Coverage at a glance (v3.0.0)

**Does**

- Discover PHP via packages (dpkg/apk), PATH / well-known binaries, IIS/Apache hints, optional `--config-root` / `--deep-root`
- Discover **nginx / PHP-FPM** and deeper **Apache** configuration (ErrorDocument / SSI / bounded `.htaccess`)
- Assess observed versions against **17 Dec 2026** upstream minima (`8.2.37`–`8.6.1`); preserve Oct CVE IDs
- Emit **configuration-condition** findings for selected Dec 2026 critical CVEs (never EXPLOITABLE/SAFE)
- Optional `--exposure` / `--remediation-policy` / `--php-source-root`; optional IR when you supply logs / telemetry / webroot / WAF exports
- Write HTML + CSV (**v4**) + status JSON locally

**Does not**

- Prove complete PHP discovery on every host layout
- Attest the **active HTTP-serving** PHP runtime or its patch state — including when nginx/FPM/Apache configs **correlate** or path versions are inferred (configuration/path ≠ verified runtime)
- Claim exploitability from observed conditions; missing evidence is not safety
- Inventory RPM databases or expand Homebrew / custom prefixes in this release
- Declare the host clean, safe, or uncompromised

Authoritative coverage contract: [docs/SUPPORTED-COVERAGE.md](docs/SUPPORTED-COVERAGE.md). nginx/FPM design: [docs/design/nginx-fpm-discovery.md](docs/design/nginx-fpm-discovery.md).

---

## Documentation

| Topic | Document |
| --- | --- |
| **Docs index** | [docs/README.md](docs/README.md) |
| Installation (consultants) | [docs/INSTALL-FOR-CONSULTANTS.md](docs/INSTALL-FOR-CONSULTANTS.md) |
| Understanding reports | [docs/UNDERSTANDING-REPORTS.md](docs/UNDERSTANDING-REPORTS.md) |
| Platforms & coverage | [docs/SUPPORTED-COVERAGE.md](docs/SUPPORTED-COVERAGE.md) |
| Advanced usage | [docs/ADVANCED-USAGE.md](docs/ADVANCED-USAGE.md) |
| Enterprise (Intune / GPO / collection) | [docs/deployment/](docs/deployment/) |
| Security / disclosure | [SECURITY.md](SECURITY.md) |
| Release notes | [docs/RELEASE-NOTES.md](docs/RELEASE-NOTES.md) · [v3.0.0](docs/releases/v3.0.0.md) |
| Roadmap | [docs/ROADMAP.md](docs/ROADMAP.md) |

---

## Safety defaults

Read-only local scan · no PHP execution · no automatic upload · no browser open · offline by default.

Authorize every scan. Keep reports inside the engagement boundary. Report product defects via Issues (redact customer data); report scanner security issues privately per [SECURITY.md](SECURITY.md).
