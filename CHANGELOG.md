# Changelog

All notable changes to Souq Posture are recorded here.

## [0.1.0] - 2026-12-18

### Added

- Read-only CLI with `init`, `scan`, `report` and `version` commands.
- Passive domain checks: SPF, DMARC, DKIM, DNSSEC, MTA-STS, TLS-RPT, domain expiry, certificate expiry/hostname/trust, legacy TLS, security headers, cookie flags, CORS, directory listing, exposed paths, subdomains, dangling CNAMEs and public cloud bucket names.
- Repository checks for secrets and Nigerian PII: AWS keys, private keys, database URLs, generic API keys, Google API keys, Slack tokens, bearer tokens, BVN, NIN, TIN, account numbers and phone numbers.
- OSV dependency vulnerability lookup and CycloneDX SBOM output.
- Optional Trivy container image scan when `trivy` is on `PATH`.
- Infrastructure-as-code checks for Terraform, Kubernetes, Docker Compose and CloudFormation.
- Redaction of secrets, PII and long identifiers before evidence reaches reports.
- HTML, PDF, Markdown, JSON and SARIF 2.1.0 reports with executive summary, findings, remediation plan, control mappings (CBN CSF, NDPA/GAID, NIST CSF 2.0, ISO 27001:2022, PCI DSS 4.0), incident reporting quick reference and evidence appendix.
- Embedded YAML rule packs and control mappings.
- Authorisation flags for network scans and private host protection.
- Dockerfile, GitHub Action, scan and release workflows, demo lab and tests.

[0.1.0]: https://github.com/souqlimited/souq-posture/releases/tag/v0.1.0
