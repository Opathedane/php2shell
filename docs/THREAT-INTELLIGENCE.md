# Threat intelligence and detection policy

## Evidence hierarchy

1. **Authoritative**: official php.net release notes/patch commits and distro/vendor backport notices; only source for fixed version and affected version rule definitions.
2. **Corroborated**: verified independent technical analysis and reproduceable, benign lab experiments; use to design controls, but not to certify systems safe unless exact preconditions and false negatives are understood.
3. **Context**: VirusTotal Internet Scanning data, observed PHP version banners, attack surface or open ports; prioritisation only, not CVE exploitability or proof of compromise.
4. **Unverified**: social media PoC screenshots, leaked claims or one-off indicators; **exclude from detection rules** pending validation.

## Specific constraints

- The user-requested unverified X PoC and its technical assertions are **not used** in scanner signatures or risk classification.
- PHP version hidden from HTTP does not mean PHP absent (VirusTotal survey 21 Oct 2026).
- `session.upload_progress.enabled=Off` is not an independently proven full mitigation. `expose_php=Off` only hides a banner.
- Edge WAF configuration can reduce risk but may be bypassed when the origin is reachable; never mark patched because of WAF.
- A PHP build can be vendor-patched without changing upstream minor/patch representation; correlate build IDs and package vendor security notice.
- An existing compromise can survive patching; historical investigation is a separate workflow.
- CLI PHP version is not evidence of FPM/mod_php/CGI version; repo PHP version is not a deployment assertion; Docker tag is not image attestation.
- Threat intelligence from VirusTotal can inform priorities via opt-in analyst workflows but does not require uploading any customer data from scanner.

## In v2.7.0

- Compromise investigation assist: offline access/error-log review, offline process/EDR telemetry (`--process-telemetry`: MDE, Sysmon, auditd, Elastic ECS), passive webroot metadata investigation, independent statuses, research-backed PHP/Apache error patterns and web/PHP process-relationship leads. See [COMPROMISE-INVESTIGATION.md](COMPROMISE-INVESTIGATION.md) and [releases/v2.7.0.md](releases/v2.7.0.md).
- **v2.8.1** (published 25 October 2026): security-detection maintenance informed by ReliaQuest and Palo Alto Networks Unit 42 (**research published/covered 22–25 Oct 2026**; product release date independent). ReliaQuest multi-signal sequences (`zend_mm_heap`, AH00052 Abort, OOM Unknown on line 0), POST 5xx correlation-only assist, Unit 42 agentic delimiters, conservative confidence ladder. Does **not** claim every published technique (body markers, LDAP inventories, same-request identity without PID). Notes: [releases/v2.8.1.md](releases/v2.8.1.md).
- **v2.8.2** (published 27 October 2026): discovery correctness only (WampServer path inference / bounded config roots). **No** new detection rules. CISA KEV listing (26 Oct 2026) and CISA TLP:CLEAR Sigma hunting content are **deferred** for a future maintenance decision after source-integrity / false-positive review — not imported into the scanner. Notes: [releases/v2.8.2.md](releases/v2.8.2.md).
- **v3.0.0** (published 17 December 2026): Dec 17 2026 upstream minima + configuration-condition assessment for five critical CVEs. Condition statuses never claim EXPLOITABLE/SAFE; missing evidence is not safety. Does **not** import new CTI/IOC packs or CISA Sigma by default. Notes: [releases/v3.0.0.md](releases/v3.0.0.md).
- AWS MadPot source IPs remain **weak** threat-intelligence candidates only; not imported as proof of exploitation or compromise.

## Planned validated features (not delivered)

- Authoritative version/advisory rule bundle signed by the maintainer, no unattended auto-update.
- Real serving-runtime evidence per SAPI, IIS and popular vendor hosting panels, container layers, OS package backports.
- Optional weak client-IP observations with forced low confidence and investigate-not-block guidance.
- Separate signed offline evidence bundles and customer-safe transfer, tenant-bound ingestion, identity verification, evidence chain of custody.
- Authorized perimeter origin-versus-WAF check as a separate consenting module (no network requests in default scanner).
- Generic webshell/`eval` content scanning (explicitly out of scope for v2.7.0).

Reference: https://blog.virustotal.com/2026/10/sizing-php-exposure-window-for-cve-2026.html
