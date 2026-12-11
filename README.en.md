# PQ-Ready: a post-quantum readiness scanner for websites

[中文](README.md)

Give it a list of websites. It checks how far each one is from post-quantum migration and produces a 0–100 score and a report with charts.

Once a quantum computer can break RSA and elliptic curves, encrypted traffic recorded today can be decrypted ("harvest now, decrypt later"). The defense is post-quantum key exchange, which only exists in TLS 1.3. PQ-Ready checks four things:

| Check                     | How                                                                                               | Points |
| ------------------------- | ------------------------------------------------------------------------------------------------- | ------ |
| Post-quantum key exchange | Offer only post-quantum hybrid groups (X25519MLKEM768 and two others) and see whether a TLS 1.3 handshake completes | 50     |
| TLS 1.3                   | One handshake with TLS 1.3 forced                                                                 | 20     |
| Certificate lifetime      | ≤ 47 days: 20, ≤ 100 days: 15, ≤ 200 days: 8                                                      | 20     |
| Certificate key           | EC ≥ 256 bits or RSA ≥ 3072 bits: 10, RSA-2048: 5                                                 | 10     |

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

python -m pqready doctor
python -m pqready scan targets/sample.txt -o results.csv
python -m pqready report results.csv -o reports/
```

The last three commands run a self-check (is OpenSSL right, try one site), scan 8 sample sites (about 15 seconds), and write `reports/report.md` with its charts.

`bash setup_mac.sh` does the install, the environment and a self-check in one step.

Linux: if the system `openssl` is 3.5 or newer (it is on Debian 13), it works as is. You can also point the `PQREADY_OPENSSL` environment variable at another binary. The weekly automated scan runs on Linux.

## Usage

```bash
python -m pqready scan TARGETS_FILE -o results.csv
python -m pqready report results.csv -o reports/
python -m pqready report results.csv -o reports/ --lang en
python -m pqready doctor [SITE]
```

- `report --lang en` writes the English version: `report.en.md`, with `.en` in the chart file names too.
- `scan --history DIR` leaves a copy of the results in DIR, named by date. `report --history DIR` adds a trend section built from those copies.
- `doctor` checks the environment and saves one site's raw handshake output to `doctor.txt`.

The targets file has one hostname per line:

```text
# text after a hash is a comment
[tech]                # square brackets start a category (optional); the report compares categories
www.google.com
github.com
[local]
localhost:8443        # a port is allowed
```

You can list a root domain or the www host. A root domain is often answered by a different server, so the tool first requests the home page, follows a redirect between X and www.X, and measures the host it lands on (the `scanned_host` column). If X does not resolve, or answers with neither a page nor a redirect, the tool also looks at www.X. A redirect to any other hostname (a login page, an overseas site) is not followed, and that name is only recorded in the `redirect` column. When the main site is some other subdomain (home.treasury.gov, for example), list that host directly. `targets/sites50.txt` holds the 50 sites behind the sample results.

`results.csv` has one row per site: the host that was measured, the CDN or hosting platform if recognized and the evidence for it (DNS alias, `Server` and `Via` headers), the four checks, the negotiated key-exchange group, the handshake signature algorithm, whether the server answers a ClientHello that carries a post-quantum key, the certificate and its chain, score and grade. A non-empty `error` column means a step could not be measured, such as a handshake timeout. That check counts as unsupported and the row is worth rechecking. Unreachable sites get no score, and the reason is in the same column.

## How it measures

Each site gets three steps, all things a browser normally does, with at least 1 second between sites:

1. Request the home page and read only the response headers. Follow redirects between X and www.X to the host visitors end up on. The same connection gives the certificate chain and protocol version, and the DNS name and headers are used to recognize a CDN. A site that cannot be reached is tried once more after a few seconds.
2. Handshake with `openssl s_client -tls1_3`. The ClientHello carries both a post-quantum and a classical key share, like a current browser. Success means TLS 1.3 is supported, and the negotiated group and handshake signature algorithm are recorded.
3. Handshake again offering only post-quantum hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Success means the server supports at least one of them.

When a handshake does not succeed, the tool first decides whether the feature is unsupported or simply could not be measured:

- It counts as unsupported when that is certain: the server sent a TLS alert; or the home page visit offered TLS 1.3 and the server chose an older version; or the default handshake works and only the post-quantum one fails (the server closes the connection, or it resets or ignores it and a control handshake with the default settings still works).
- When it is unclear whether the feature is missing or the network failed, the check is "not measured": it counts as unsupported, and the reason goes into `error`.
- If the home page visit in step 1 negotiated TLS 1.3, the site counts as supporting TLS 1.3 even when step 2 did not complete, and `error` says so.

Some servers do not answer a ClientHello that carries a post-quantum key at all and only answer one with classical groups (current browsers send a post-quantum key by default). Such sites are marked in the `pq_hello` column. When the home page visit runs into this, it retries with a ClientHello that carries only classical groups.

## Limits of the results

- It follows redirects only between X and www.X (stanford.edu to www.stanford.edu), never to another subdomain or another domain.
- For a site behind a CDN it measures the CDN edge, not necessarily the site's own servers. CDNs are recognized first from the name DNS finally points to and then from response headers, and an unrecognized CDN does not mean there is none.
- Results depend on when and where you scan: many sites route visitors to different edges by location.
- It only recognizes the three hybrid groups listed above.
- Post-quantum key exchange is not the same as being post-quantum secure: certificates and handshake signatures still use classical algorithms.

## Tests

```bash
bash tests/local_servers.sh
python -m pytest -q
```

Run the first command in one terminal. It starts four local test servers (post-quantum / TLS 1.3 only / TLS 1.2 only / another hybrid group). Run the second in another terminal. A few tests are skipped when the test servers are not running.

## Weekly automated scan

`.github/workflows/weekly-scan.yml` makes GitHub scan `targets/survey.txt` every Monday:

- the results go into `history/`, one file per scan, named by date;
- the latest reports in Chinese and English, with their charts and a trend chart, go into `docs/latest/`;
- the job then commits both back to the repository. It can also be started by hand from the Actions page on GitHub.

The job scans from GitHub's servers in the US, so its results can differ slightly from a scan on your own computer. Only this job writes to `history/`, which keeps every point on the trend chart comparable.

## Responsible use

It only does what a browser visit does: it requests the home page (headers only, following at most 5 redirects) and makes a few ordinary TLS handshakes per site. No vulnerability scanning, no port scanning, no internal networks, and at least 1 second between sites.

## Project layout

```text
pqready/
  __main__.py   command-line entry point
  web.py        visits the home page: finds the main site, gets the certificate chain and headers, recognizes CDNs
  probe.py      handshake checks through openssl s_client
  cert.py       parses the certificate and its chain
  score.py      scoring rules
  scan.py       batch scan: rate limit, recorded failure reasons, CSV output
  report.py     Markdown report and charts
  doctor.py     environment self-check
tests/          tests and the local test server script
targets/        site lists: sample.txt (8 sites), sites50.txt (50 sites), survey.txt (269 sites, with the source and selection rule for each category)
history/        results of the weekly automated scans, one file each
docs/latest/    report from the latest automated scan
docs/sample/    sample report
.github/workflows/weekly-scan.yml   the weekly automated scan
```

## About

This is a hackathon project. The code and tests were written by Claude, Anthropic's AI assistant. The author ran the manual experiments, the tests and the scans, and is responsible for the conclusions and the demo.
