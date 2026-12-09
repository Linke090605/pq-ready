# PQ-Ready: a post-quantum readiness scanner for websites

[中文](README.md)

Give it a list of websites. It checks how far each one is from post-quantum migration and produces a 0–100 score and a report with charts.

Once a quantum computer can break RSA and elliptic curves, encrypted traffic recorded today can be decrypted ("harvest now, decrypt later"). The defense is post-quantum key exchange, which only exists in TLS 1.3. PQ-Ready checks four things:

| Check | How | Points |
| --- | --- | --- |
| Post-quantum key exchange | Offer X25519MLKEM768 as the only key-exchange group and see whether a TLS 1.3 handshake completes | 50 |
| TLS 1.3 | One handshake with TLS 1.3 forced | 20 |
| Certificate lifetime | ≤ 47 days: 20, ≤ 100 days: 15, ≤ 200 days: 8 | 20 |
| Certificate key | EC ≥ 256 bits or RSA ≥ 3072 bits: 10, RSA-2048: 5 | 10 |

Grades: A ≥ 85, B 65–84, C 40–64, D < 40.

## Sample results

Scanned from the US on December 9, 2026: the main sites of 50 organizations, 10 each from tech, finance, universities, US government, and Chinese websites.

- 36 (72%) support post-quantum key exchange, and 44 (88%) support TLS 1.3.
- Grades: 19 A, 17 B, 1 C, 13 D.
- All 50 certificates use RSA or elliptic-curve keys. Key exchange is migrating; signatures have not started.
- A first pass scanned root domains (stanford.edu instead of www.stanford.edu) and found only 23 with post-quantum key exchange. A root domain is often answered by a different server, usually with an older configuration.

![Support by category](docs/sample/categories.png)

The chart labels are in Chinese. Rows from top to bottom: US government, finance, tech, universities, Chinese websites. Left column: post-quantum key exchange. Right column: TLS 1.3.

Full sample report (in Chinese): [docs/sample/report.md](docs/sample/report.md)

## Run it in 5 minutes (macOS)

You need Homebrew and Python 3.10 or newer. The `openssl` that ships with macOS is LibreSSL and cannot test post-quantum algorithms, so install OpenSSL 3.5 or newer.

```bash
brew install openssl@3
python3 -m venv --copies .venv && source .venv/bin/activate
pip install -r requirements.txt

python -m pqready scan targets/sample.txt -o results.csv   # 8 sites, about 15 seconds
python -m pqready report results.csv -o reports/           # writes reports/report.md and three charts
```

`bash setup_mac.sh` does the install, the environment and a self-check in one step.

Other systems: point the `PQREADY_OPENSSL` environment variable at an `openssl` binary, version 3.5 or newer. Only macOS has been fully tested so far.

## Usage

```bash
python -m pqready scan TARGETS_FILE -o results.csv
python -m pqready report results.csv -o reports/
```

The targets file has one hostname per line:

```text
# text after a hash is a comment
[tech]                # square brackets start a category (optional); the report compares categories
www.google.com
github.com
[local]
localhost:8443        # a port is allowed
```

List the hostname visitors actually use, usually the one with www. A root domain is often answered by a different server, and scanning it understates the site. `targets/sites50.txt` holds the 50 sites behind the sample results.

`results.csv` has one row per site: the four checks, certificate details, score and grade. A non-empty `error` column means a step could not be measured, such as a handshake timeout. That check counts as unsupported and the row is worth rechecking. Unreachable sites get no score, and the reason is in the same column.

## How it measures

Each site gets at most 3 connections, all ordinary TLS handshakes like a browser makes, with at least 1 second between sites:

1. Fetch the certificate with Python's `ssl` and read the key type, key size and lifetime.
2. Handshake with `openssl s_client -tls1_3`. Success means TLS 1.3 is supported.
3. Handshake again with `-groups X25519MLKEM768`. The client offers only that group, so success means the server supports it.

A failed handshake is one of two things. If the server clearly refuses (it sends a TLS alert, or in step 3 it simply closes the connection), the check counts as unsupported. A timeout or a connection reset counts as not measured, and the reason goes into `error`.

## Limits of the results

- It scans the hostname in the list and does not follow redirects.
- For a site behind a CDN it measures the CDN edge, not necessarily the site's own servers.
- Results depend on when and where you scan: many sites route visitors to different edges by location.
- It only recognizes one hybrid group, X25519MLKEM768.
- Post-quantum key exchange is not the same as being post-quantum secure: certificates and handshake signatures still use classical algorithms.

## Tests

```bash
bash tests/local_servers.sh   # terminal 1: three local test servers (post-quantum / TLS 1.3 only / TLS 1.2 only)
python -m pytest -q           # terminal 2: runs all tests; a few are skipped when the test servers are not running
```

## Responsible use

It only makes ordinary TLS handshakes, the same as a browser visit. No vulnerability scanning, no port scanning, no internal networks, and at least 1 second between sites.

## Project layout

```text
pqready/
  __main__.py   command-line entry point
  probe.py      handshake checks through openssl s_client
  cert.py       fetches and parses the certificate
  score.py      scoring rules
  scan.py       batch scan: rate limit, recorded failure reasons, CSV output
  report.py     Markdown report and charts
tests/          tests and the local test server script
targets/        site lists: sample.txt (8 sites), sites50.txt (50 sites)
docs/sample/    sample report
```

## About

This is a hackathon project. The code and tests were written by Claude, Anthropic's AI assistant. The author ran the manual experiments, the tests and the scans, and is responsible for the conclusions and the demo.
