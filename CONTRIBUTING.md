# Contributing to Souq Posture

Thank you for improving Souq Posture. Keep contributions small, tested and safe.

## Before you start

- Read the README and SECURITY.md.
- For a new check, open an issue describing the risk, the evidence it should capture and why it is safe and passive.
- Do not submit offensive payloads, credential attacks, scraper tricks or checks that bypass authentication.

## Development

Requirements: Go 1.23 or newer.

```bash
gofmt -w .
go vet ./...
go test ./...
go build -o souqposture ./cmd/souqposture
```

## Adding a rule

1. Add the rule metadata and detection to the relevant YAML pack under `rules/` or to `internal/rules/rules.go` for built-in checks.
2. Keep severity, confidence, remediation and references accurate and plain English.
3. Redact evidence before it reaches a finding. Never place raw secrets, BVN, NIN or full account numbers in evidence.
4. Add a synthetic fixture under `examples/vulnerable-demo-lab` if useful.
5. Add a test under `internal/` that proves the finding fires and the raw value does not appear.

## Pull requests

- One topic per pull request.
- Include a short description of the change, test results and any new limitations.
- Keep existing report formats backward compatible where possible.
- Do not add telemetry, remote code loading or upload of scan data by default.
- Do not claim CBN approval, certification or audit equivalence in output.

## Commit style

Use short imperative messages, for example:

```
add DMARC none policy check
fix redaction of TIN values in .env evidence
```

## Licence

By contributing, you agree that your contribution is licensed under the MIT licence in LICENSE.
