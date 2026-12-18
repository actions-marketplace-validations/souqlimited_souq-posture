# Vulnerable demo lab

This directory contains deliberately unsafe fictional configuration and fake credentials for testing Souq Posture.

Do not deploy it. Every secret and identifier in this folder is synthetic and invalid.

Run the scanner against it:

```bash
go run ./cmd/souqposture scan --repo examples/vulnerable-demo-lab --offline --out /tmp/souqposture-demo
```
