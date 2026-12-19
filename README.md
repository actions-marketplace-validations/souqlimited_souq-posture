## Souq Posture

[![Release](https://img.shields.io/github/v/release/souqlimited/souq-posture)](https://github.com/souqlimited/souq-posture/releases)
[![Go Reference](https://img.shields.io/badge/Go%20Reference-pkg.go.dev-00ADD8?logo=go&logoColor=white)](https://pkg.go.dev/github.com/souqlimited/souq-posture)
[![License](https://img.shields.io/github/license/souqlimited/souq-posture)](./LICENSE)
[![Public Good](https://img.shields.io/badge/Public%20Good-yes-brightgreen)](https://github.com/souqlimited/souq-posture)

**Open-source, read-only security posture scanner and Nigerian compliance report generator.**

Souq Posture checks a domain or a local repository for common exposure, masks secrets and personal data, and produces reports for founders, security teams, auditors, and boards. It maps findings to Nigerian and international control language and never exploits, logs in to, or changes a target.

### Why

Souq Posture closes the security and compliance gap for Nigerian startups and SMEs with no security team, and delivers a useful, safe report in under 15 minutes.

| Question | Answer |
|---|---|
| Why does Souq Posture exist? | Nigerian startups, fintechs and banks face security and compliance questions from [CBN](https://www.cbn.gov.ng/Out/2024/BSD/CBN%20Risk-Based%20Cybersecurity%20Framework%20for%20DMBs%20and%20PSBs_2024.pdf), [NDPC](https://ndpc.gov.ng/wp-content/uploads/2025/07/NDP-ACT-GAID-2025-MARCH-20TH.pdf) and [PCI](https://www.pcisecuritystandards.org/about_us/press_releases/securing-the-future-of-payments-pci-ssc-publishes-pci-data-security-standard-v4-0/), yet many have no security team. Souq Posture gives them a fast, safe, read-only scan and a plain-English report with prioritised fixes and control mappings. It turns a vague worry into evidence a founder, auditor or board can act on. |
| Who will use it? | Founders and small security teams at Nigerian startups and fintechs; compliance and risk officers at banks and payment service banks; auditors, consultants and data protection officers; boards and investors who need a clear risk view; developers who want the scan in CI through the GitHub Action. |

### What it checks

| Group | Examples |
|---|---|
| Email and domain trust | SPF, DMARC, DKIM, DNSSEC, MTA-STS, TLS-RPT, domain expiry |
| Web and TLS | certificate expiry/hostname/trust, legacy TLS, security headers, cookie flags, CORS, directory listing, exposed paths |
| Public attack surface | certificate transparency subdomains, interesting non-production hosts, dangling CNAMEs, public cloud buckets |
| Secrets and Nigerian PII | AWS keys, private keys, database URLs, API keys, BVN, NIN, TIN, account numbers, phone numbers |
| Dependencies and containers | OSV vulnerability lookup, CycloneDX SBOM, optional Trivy image scan |
| Infrastructure as code | Terraform, Kubernetes, Docker Compose and CloudFormation misconfigurations |

Version 1.0 is passive and read-only. It is not a penetration test, audit or certification. Only scan systems you own or have written permission to assess.

### Build and install

Requires Go 1.26 or newer.

```bash
go build -o souqposture ./cmd/souqposture
```

Docker:

```bash
docker build -t souqposture .
docker run --rm -v "$PWD:/work" souqposture scan --repo . --offline --out /work/souqposture-report
```

With the GitHub Action in `.github/workflows/scan.yml` or `action.yml`.

### Quick start

Create a scope file:

```bash
./souqposture init
```

Scan a local repository offline:

```bash
./souqposture scan --repo . --offline --out souqposture-report --format html,pdf,md,json,sarif
```

Scan a domain you own or have written permission to test:

```bash
./souqposture scan \
  --domain example.com \
  --authorised-by "CISO" \
  --authorisation-ref "SEC-2026-014" \
  --out souqposture-report
```

Network scans require `--authorised-by` and `--authorisation-ref`, or those fields set in `.souqposture.yaml`. `--offline` is for repository and image scans; domain scans run in online mode only.

Regenerate reports from saved JSON:

```bash
./souqposture report --input souqposture-report/findings.json --out souqposture-report --brand "Your Brand"
```

Seed the demo lab if you want to see redaction and findings work:

```bash
./souqposture scan --repo examples/vulnerable-demo-lab --offline --out /tmp/souqposture-demo
```

### Commands and flags

| Command | Purpose |
|---|---|
| `souqposture init [--force]` | Write a `.souqposture.yaml` scope file |
| `souqposture scan` | Run checks and write reports |
| `souqposture report` | Render reports from an existing `findings.json` |
| `souqposture version` | Print version |

`scan` flags:

| Flag | Description |
|---|---|
| `--domain` | Domain to scan; repeatable or comma-separated |
| `--repo` | Local repository path; repeatable or comma-separated |
| `--image` | Container image to scan with Trivy if installed |
| `--scope` | Path to `.souqposture.yaml` (default `.souqposture.yaml`) |
| `--offline` | Disable live vulnerability and network lookups |
| `--allow-private` | Allow loopback/private hosts for isolated labs |
| `--authorised-by` | Person or role authorising the scan |
| `--authorisation-ref` | Authorisation reference or ticket |
| `--org` | Organisation shown in the report |
| `--brand` | Brand name shown in the report |
| `--out` | Output directory (default `souqposture-report`) |
| `--format` | Comma-separated: `html,pdf,md,json,sarif` |
| `--fail-on` | Exit `1` if a finding at or above this severity exists |
| `--quiet` | Suppress progress output |
| `--no-color` | Accepted for compatibility |

Exit codes: `0` success, `1` findings at or above `--fail-on`, `2` usage, authorisation or runtime error.

### Outputs

| Format | File |
|---|---|
| HTML | `report.html` |
| PDF | `report.pdf` |
| Markdown | `report.md` |
| JSON | `findings.json` |
| SARIF 2.1.0 | `report.sarif` |
| CycloneDX SBOM | `sbom.cdx.json` when dependencies are found |

The report includes an executive summary, top findings, scope and limitations, findings with redacted evidence, a remediation plan, control mappings (CBN CSF, NDPA/GAID, NIST CSF 2.0, ISO 27001:2022, PCI DSS 4.0 where relevant), incident reporting quick reference, dependencies and an evidence appendix.

### Scope file

```yaml
organisation: "Your Organisation"
brand: "Souq Posture"
authorised_by: "CISO"
authorisation_ref: "SEC-2026-014"
domains: ["example.com"]
repos: ["."]
exclude: ["examples/vulnerable-demo-lab", "node_modules"]
offline: false
allow_private: false
formats: ["html", "pdf", "md", "json"]
output: "souqposture-report"
# fail_on: "high"
```

### Rule packs and mappings

- `rules/nigerian-pii.yaml` — Nigerian PII and secret patterns, with redaction and remediation.
- `rules/headers.yaml` — HTTP security headers, cookie flags and CORS checks.
- `rules/tls.yaml` — certificate expiry, hostname, trust and legacy TLS checks.
- `rules/cbn-csf-map.yaml` — mapping from finding categories to framework controls.
- Built-in rules for email, DNS, attack surface, dependencies and infrastructure as code live in `internal/rules/rules.go`.

Rules are embedded into the binary at build time, so the tool works without a network or rule directory.

### Safety and privacy

- Read-only and passive. No exploitation, credential use, fuzzing or password attacks.
- Network scans require explicit authorisation flags.
- Loopback and private host checks are blocked unless `--allow-private` is passed.
- Secrets, BVN, NIN, TIN and long identifiers are masked before evidence reaches a report.
- No telemetry. Results stay local unless the operator chooses to share them.
- A mapping to a control is not an audit, certification or legal opinion.

### Development

```bash
gofmt -w .
go vet ./...
go test ./...
```

Add a rule in the YAML packs or `internal/rules/rules.go`, add a fixture under `examples/vulnerable-demo-lab`, and add a test. Keep new checks passive and redact evidence at creation.

### Licence

This project is licensed under the [MIT License](./LICENSE).

### Security

See [SECURITY.md](SECURITY.md) for reporting a vulnerability in Souq Posture itself.

### Copyright

(c) 2026 [Souq Limited](https://souqlimited.org/). All Rights Reserved.
