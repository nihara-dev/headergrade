# 🛡️ HeaderGrade — HTTP Security Header Grader

A Python CLI tool that fetches any website and grades its HTTP response headers against security best practices — similar in spirit to securityheaders.com, but self-built and runnable from your terminal.

## Why I built this
Missing security headers (like `Content-Security-Policy` or `Strict-Transport-Security`) are one of the fastest, lowest-effort checks in a web application security assessment, and something I regularly checked manually during my own web app testing. HeaderGrade automates that first pass into a graded, terminal-friendly report.

## Features
- Checks 8 key security headers: HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy
- Weighted point system with a letter grade (A-F)
- Flags information-disclosure headers (`Server`, `X-Powered-By`) that leak stack details
- Zero third-party dependencies — pure Python standard library
- `--verbose` flag to dump all raw response headers

## Usage
```bash
python headergrade.py -u https://example.com
python headergrade.py -u example.com -v
```

## Example output
```
=================================================================
 GRADE: B   (70% of security header checks passed)
=================================================================
 [+] PRESENT  Strict-Transport-Security        (15 pts)
 [+] PRESENT  Content-Security-Policy          (20 pts)
 [-] MISSING  Permissions-Policy               (10 pts)
        -> Restricts access to browser features like camera, mic, geolocation.
```

## Tech Stack
`Python 3` `urllib` `ssl`

## Disclaimer
For authorized security assessment and educational purposes only.

---
Built by **Nihara Dewindini** — Cyber Security Undergraduate, SLIIT
