# v3.0.0 configuration-condition fixtures

Synthetic Apache / php.ini snippets for Dec 17 2026 critical condition assessors.
Used by unit tests in `internal/audit/condition_engine_test.go` and related apache/ini tests.
Not customer data. Missing evidence in a fixture is intentional for incomplete paths.

| Dir | CVE focus |
| --- | --- |
| apache-errordoc | CVE-2026-151113 ErrorDocument / PHP-backed error paths |
| apache-ssi | CVE-2026-150630 SSI / Includes / virtual() |
| mysql-charset | CVE-2026-151070 gb18030 / mysqli.default_charset |
| opcache-jit | CVE-2026-150691 opcache.jit / jit_buffer_size |
| locale-shell | CVE-2026-128988 locale / escapeshell* / mail arity (source) |
