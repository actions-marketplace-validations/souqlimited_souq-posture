# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | Yes |

## Reporting a vulnerability in Souq Posture

Email **tech@souqlimited.org** with:

- a short description of the issue and its impact;
- steps to reproduce or a proof of concept;
- the version, operating system and command used;
- any suggested fix or mitigation.

Please do not open a public issue for an unfixed vulnerability. We aim to acknowledge reports within three working days and will agree a disclosure timeline with you. Do not include real customer data, real BVN, NIN or live credentials in a report; use synthetic test data.

## Safe harbour

We will not pursue legal action against researchers who make a good-faith effort to follow this policy, avoid privacy violations, avoid service disruption and only test the Souq Posture tool or systems they own or are authorised to test.

## Scope

This policy covers the Souq Posture source code, release binaries and official container image. It does not cover third-party systems, domains or services scanned by users of the tool. Users must only scan systems they own or have written permission to assess.

## What the tool does not do

Souq Posture is a passive, read-only posture scanner. It does not exploit vulnerabilities, authenticate, brute force, fuzz or modify targets. A report from the tool is not a penetration test, audit, certification or legal opinion.
