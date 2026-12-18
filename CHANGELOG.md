# Changelog

All notable changes to Souq Posture are recorded here.

## [1.0.2] - 2026-12-18

### Changed

- Rebuilt the PDF report layout with a dark title band, coloured grade circle, severity stat tiles, structured section headings, severity badges, evidence code boxes and aligned finding rows.
- Added PDF bookmarks for every section and finding, document metadata, running headers and "Page X of Y" footers.
- Kept findings together across page breaks and stopped orphaned headings.
- Added a footer reading `SOUQ POSTURE | Security posture report | Souq Limited`, with "Souq Limited" linked to https://souqlimited.org/.
- Regenerated `examples/report.pdf` with the new layout.

## [1.0.1] - 2026-12-18

### Changed

- Added Release, Go Reference, License and Public Good badges to the README.
- Reworked the README Why section into a table with official links to CBN, NDPA and PCI documents.
- Added GitHub Action branding: check-circle icon in white.
- Updated `github.com/miekg/dns` to 1.1.74 and GitHub Actions to checkout v7, setup-go v7 and upload-artifact v7.
- Moved the build to Go 1.26 across the Dockerfile, workflows and docs, replacing `golang:1.23-alpine` with `golang:1.26-alpine`.

### Fixed

- Replaced the empty devcontainers Dependabot entry with Go, GitHub Actions and Docker updates.

## [1.0.0] - 2026-12-18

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

[1.0.2]: https://github.com/souqlimited/souq-posture/releases/tag/v1.0.2
[1.0.1]: https://github.com/souqlimited/souq-posture/releases/tag/v1.0.1
[1.0.0]: https://github.com/souqlimited/souq-posture/releases/tag/v1.0.0
