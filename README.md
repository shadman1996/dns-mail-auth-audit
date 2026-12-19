# dns-mail-auth-audit

**Zero-dependency SPF, DMARC, and DKIM email authentication & spoofing-risk auditor with A+–F grading and remediation guidance.**

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib)-126f66)
![Output](https://img.shields.io/badge/output-Text%20%7C%20JSON%20%7C%20MD-5646bc)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## Features

- **SPF validation (RFC 7208)** — Flags missing SPF, multiple conflicting `v=spf1` records, permissive `+all` / `?all`, deprecated `ptr` mechanisms, and **>10 DNS lookup limit** violations.
- **DMARC evaluation** — Checks enforcement policy (`p=reject` / `quarantine` / `none`), percentage (`pct`), subdomain spoofing policy (`sp`), and aggregate reporting (`rua`).
- **DKIM hygiene** — Detects missing selectors, revoked empty `p=` keys, and short RSA keys (`<2048` bits).
- **A+–F spoofing-resistance grading** — Outputs actionable remediation guidance in Text, JSON, or Markdown, plus a CI `--min-score` gate.

## Quickstart

```sh
python mail_auth_audit.py samples/domains.json
python mail_auth_audit.py samples/domains.json --format markdown
python mail_auth_audit.py samples/domains.json --min-score 80
python -m unittest discover -v
```

## License

[MIT](LICENSE) © 2026 Shadman Ahsan
