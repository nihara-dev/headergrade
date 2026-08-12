#!/usr/bin/env python3
"""
HeaderGrade - HTTP Security Header Grader
Author: Nihara Dewindini

Fetches a URL and grades its HTTP response headers against security
best practices (similar in spirit to securityheaders.com), highlighting
which protective headers are present, missing, or misconfigured.

Usage:
    python headergrade.py -u https://example.com
    python headergrade.py -u example.com -v
"""

import argparse
import sys
import urllib.request
import urllib.error
import ssl

# (header name, points if present, description)
CHECKS = [
    ("Strict-Transport-Security", 15, "Forces browsers to use HTTPS, preventing downgrade/MITM attacks."),
    ("Content-Security-Policy", 20, "Restricts which scripts/resources can load, mitigating XSS."),
    ("X-Frame-Options", 15, "Prevents clickjacking by blocking the page from being framed."),
    ("X-Content-Type-Options", 10, "Stops browsers from MIME-sniffing responses away from declared type."),
    ("Referrer-Policy", 10, "Controls how much referrer information is leaked on navigation."),
    ("Permissions-Policy", 10, "Restricts access to browser features like camera, mic, geolocation."),
    ("Cross-Origin-Opener-Policy", 10, "Isolates browsing context to prevent cross-origin attacks (Spectre-class)."),
    ("Cross-Origin-Resource-Policy", 10, "Restricts which origins can load this resource."),
]

INFO_HEADERS = ["Server", "X-Powered-By"]  # headers that can leak stack info if too verbose


def banner():
    print(r"""
  _   _                _           ____                _
 | | | | ___  __ _  __| | ___ _ __/ ___|_ __ __ _  __| | ___
 | |_| |/ _ \/ _` |/ _` |/ _ \ '__| |  _| '__/ _` |/ _` |/ _ \
 |  _  |  __/ (_| | (_| |  __/ |  | |_| | | | (_| | (_| |  __/
 |_| |_|\___|\__,_|\__,_|\___|_|   \____|_|  \__,_|\__,_|\___|

 HTTP Security Header Grader | by Nihara Dewindini
""")


def fetch_headers(url):
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "HeaderGrade/1.0"})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
        return dict(resp.getheaders()), resp.geturl(), resp.status


def grade(headers):
    total_possible = sum(points for _, points, _ in CHECKS)
    earned = 0
    results = []
    header_keys_lower = {k.lower(): k for k in headers}

    for name, points, desc in CHECKS:
        present = name.lower() in header_keys_lower
        if present:
            earned += points
        results.append((name, present, points, desc))

    pct = round((earned / total_possible) * 100)
    if pct >= 85:
        letter = "A"
    elif pct >= 70:
        letter = "B"
    elif pct >= 50:
        letter = "C"
    elif pct >= 30:
        letter = "D"
    else:
        letter = "F"

    leaks = [h for h in INFO_HEADERS if h.lower() in header_keys_lower]
    return results, pct, letter, leaks


def main():
    parser = argparse.ArgumentParser(description="HeaderGrade - HTTP Security Header Grader")
    parser.add_argument("-u", "--url", required=True, help="Target URL (e.g. https://example.com)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print all raw response headers")
    args = parser.parse_args()

    banner()
    try:
        headers, final_url, status = fetch_headers(args.url)
    except urllib.error.URLError as e:
        print(f"[!] Could not reach {args.url}: {e}")
        sys.exit(1)

    print(f"[*] Target: {final_url}  (HTTP {status})\n")

    results, pct, letter, leaks = grade(headers)

    print("=" * 65)
    print(f" GRADE: {letter}   ({pct}% of security header checks passed)")
    print("=" * 65)

    for name, present, points, desc in results:
        status_str = "PRESENT " if present else "MISSING "
        marker = "[+]" if present else "[-]"
        print(f" {marker} {status_str} {name:<32} ({points} pts)")
        if not present:
            print(f"        -> {desc}")

    if leaks:
        header_keys_lower = {k.lower(): k for k in headers}
        print("\n[!] Information disclosure warning:")
        for h in leaks:
            actual_key = header_keys_lower.get(h.lower())
            print(f"    {h}: {headers.get(actual_key)}  (consider hiding/removing this in production)")

    if args.verbose:
        print("\n" + "-" * 65)
        print(" ALL RESPONSE HEADERS")
        print("-" * 65)
        for k, v in headers.items():
            print(f"  {k}: {v}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user.")
        sys.exit(1)
