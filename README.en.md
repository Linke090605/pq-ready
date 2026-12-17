# PQ-Ready: a post-quantum readiness scanner for websites

[中文](README.md)

Give it a list of websites. It checks how far each one is from post-quantum migration and produces a 0–100 score and a report with charts.

Weekly results for 269 well-known websites: <https://linke090605.github.io/pq-ready/>

Once a quantum computer can break RSA and elliptic curves, encrypted traffic recorded today can be decrypted ("harvest now, decrypt later"). The defense is post-quantum key exchange, which only exists in TLS 1.3. PQ-Ready checks four things:

| Check                     | How                                                                                               | Points |
| ------------------------- | ------------------------------------------------------------------------------------------------- | ------ |
| Post-quantum key exchange | Offer only post-quantum hybrid groups (X25519MLKEM768 and two others) and see whether a TLS 1.3 handshake completes | 50     |
| TLS 1.3                   | One handshake with TLS 1.3 forced                                                                 | 20     |
| Certificate lifetime      | ≤ 47 days: 20, ≤ 100 days: 15, ≤ 200 days: 8                                                      | 20     |
| Certificate key           | EC ≥ 256 bits or RSA ≥ 3072 bits: 10, RSA-2048: 5                                                 | 10     |

Grades: A ≥ 85, B 65–84, C 40–64, D < 40.

## Sample results

Scanned from the US on December 11, 2026: 269 websites (47 global top sites, 50 in finance, 72 universities, 50 US government, 50 Chinese websites). The list and the selection rule for each category are in `targets/survey.txt`.

- 180 (67%) support post-quantum key exchange, and 225 (84%) support TLS 1.3. Grades: 81 A, 99 B, 2 C, 87 D.
- The categories differ a lot: finance 46 / 50, US government 43 / 50, global top sites 35 / 47, universities 48 / 72, Chinese websites 8 / 50.
- Support mostly depends on the platform a site sits on. Akamai, Cloudflare, CloudFront and Fastly serve 162 of the sites, and all 147 of those with TLS 1.3 enabled support it. Tencent Cloud, Wangsu and Alibaba Cloud serve 26, and 1 supports it. Of the 52 sites with no recognized platform (mostly self-hosted), 13 support it.
- All 180 use X25519MLKEM768. Every handshake signature and all 268 certificate keys are RSA or elliptic-curve. Key exchange is migrating; signatures have not started.
- Results depend on where you scan from. Of the 8 Chinese websites with support, 4 were served by Akamai when visited from the US. www.mi.com was served by Wangsu in the December 9 scan and had no support; this time it was served by Akamai and had it.
- Results also depend on which hostname you scan. A trial with 50 sites on December 9 found 23 with support when scanning root domains (stanford.edu) and 36 when scanning the main sites (www.stanford.edu). This is why the tool follows redirects between X and www.X.

![Support by category](docs/sample/categories.en.png)

![Support by CDN and hosting platform](docs/sample/platforms.en.png)

Full sample report: [docs/sample/report.en.md](docs/sample/report.en.md) ([中文](docs/sample/report.md))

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
python -m pqready site results.csv -o _site
python -m pqready doctor [SITE]
```

- `report --lang en` writes the English version: `report.en.md`, with `.en` in the chart file names too.
- `scan --history DIR` leaves a copy of the results in DIR, named by date. `report --history DIR` adds a trend section built from those copies.
- `site` turns the results into one web page, `_site/index.html`, in Chinese and English. `--history DIR` adds the trend and a "since the previous scan" list. Without a results file it uses the newest file in the history folder.
- `doctor` checks the environment and saves one site's raw handshake output to `doctor.txt`. If the handshake fails, it tries several other ways so you can see which step is stuck.

The targets file has one hostname per line:

```text
# text after a hash is a comment
[tech]                # square brackets start a category (optional); the report compares categories
www.google.com
github.com
[local]
localhost:8443        # a port is allowed
```

You can list a root domain or the www host. A root domain is often answered by a different server, so the tool first requests the home page, follows a redirect between X and www.X, and measures the host it lands on (the `scanned_host` column). If X does not resolve, or answers with neither a page nor a redirect, the tool also looks at www.X. A redirect to any other hostname (a login page, an overseas site) is not followed, and that name is only recorded in the `redirect` column. When the main site is some other subdomain (home.treasury.gov, for example), list that host directly. `targets/survey.txt` holds the 269 sites behind the sample results; `targets/sites50.txt` is the original list of 50.

`results.csv` has one row per site: the host and IP address that were measured (`ip`; addresses skipped because they did not answer the handshake are in `ip_skipped`), the CDN or hosting platform if recognized and the evidence for it (DNS alias, `Server` and `Via` headers), the four checks, the negotiated key-exchange group, the handshake signature algorithm, whether the server answers a ClientHello that carries a post-quantum key, the certificate and its chain, score and grade. A non-empty `error` column means a step could not be measured, such as a handshake timeout. That check counts as unsupported and the row is worth rechecking. Unreachable sites get no score, and the reason is in the same column.

## How it measures

Each site gets three steps, all things a browser normally does, with at least 1 second between sites:

1. Request the home page and read only the response headers. Follow redirects between X and www.X to the host visitors end up on. The same connection gives the certificate chain and protocol version, and the DNS name and headers are used to recognize a CDN. A site that cannot be reached is tried once more after a few seconds.
2. Handshake with `openssl s_client -tls1_3`. The ClientHello carries both a post-quantum and a classical key share, like a current browser. Success means TLS 1.3 is supported, and the negotiated group and handshake signature algorithm are recorded.
3. Handshake again offering only post-quantum hybrid groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Success means the server supports at least one of them.

A domain often has several IP addresses, with different servers behind them. In step 1, if an address accepts the connection but does not answer the TLS handshake in time, the tool moves on to the next address and gives up after 4 such addresses. Steps 2 and 3 connect to the address that answered in step 1, so one row always describes one server.

When a handshake does not succeed, the tool first decides whether the feature is unsupported or simply could not be measured:

- It counts as unsupported when that is certain: the server sent a TLS alert; or the home page visit offered TLS 1.3 and the server chose an older version; or the default handshake works and only the post-quantum one fails (the server closes the connection, or it resets or ignores it and a control handshake with the default settings still works).
- When it is unclear whether the feature is missing or the network failed, the check is "not measured": it counts as unsupported, and the reason goes into `error`.
- If the home page visit in step 1 negotiated TLS 1.3, the site counts as supporting TLS 1.3 even when step 2 did not complete, and `error` says so.

Some servers do not answer a ClientHello that carries a post-quantum key at all and only answer one with classical groups (current browsers send a post-quantum key by default). Such sites are marked in the `pq_hello` column. When the home page visit runs into this, it retries with a ClientHello that carries only classical groups. None of the 269 sites in the sample results was marked this way.

## Limits of the results

- It follows redirects only between X and www.X (stanford.edu to www.stanford.edu), never to another subdomain or another domain.
- For a site behind a CDN it measures the CDN edge, not necessarily the site's own servers. CDNs are recognized first from the name DNS finally points to and then from response headers, and an unrecognized CDN does not mean there is none.
- Results depend on when and where you scan: many sites route visitors to different edges by location.
- When a domain has several addresses, one scan measures only one of them (the `ip` column). Servers at the other addresses may be configured differently.
- It only recognizes the three hybrid groups listed above.
- Post-quantum key exchange is not the same as being post-quantum secure: certificates and handshake signatures still use classical algorithms.

## Tests

```bash
bash tests/local_servers.sh
python -m pytest -q
```

Run the first command in one terminal. It starts four local test servers (post-quantum / TLS 1.3 only / TLS 1.2 only / another hybrid group). Run the second in another terminal. A few tests are skipped when the test servers are not running.

On every code push to `master`, GitHub Actions also runs the whole suite in a container that has OpenSSL 3.5 and PostgreSQL, with nothing skipped (`.github/workflows/image.yml`).

## Weekly automated scan

`.github/workflows/weekly-scan.yml` makes GitHub scan `targets/survey.txt` every Monday:

- the results go into `history/`, one file per scan, named by date;
- the latest reports in Chinese and English, with their charts and a trend chart, go into `docs/latest/`;
- the job then commits both back to the repository. It can also be started by hand from the Actions page on GitHub.

The job scans from GitHub's servers in the US, so its results can differ slightly from a scan on your own computer. Only this job writes to `history/`, which keeps every point on the trend chart comparable.

## Public page

The results of the latest automated scan are at <https://linke090605.github.io/pq-ready/>. One dot is one website, grouped by category or by platform. The table below it can be searched, filtered and sorted, and each website opens to its handshake and certificate details.

`.github/workflows/site.yml` publishes it. After a push to master and after each weekly scan, it builds one `index.html` from the newest results in `history/` and deploys it to GitHub Pages. The page is not committed to the repository. In the repository's Settings → Pages, Source has to be set to GitHub Actions.

To preview it on your own computer:

```bash
python -m pqready site results.csv -o _site
open _site/index.html
```

- The page is a single file. It loads no outside scripts, fonts or images, and building it needs only the Python standard library.
- The IP address that was measured is not published.
- Strings such as the Server header and the certificate issuer are chosen by the scanned server. The page shows them as plain text only, and its content security policy allows nothing but its own script and style to run.

## Monitoring service (beta, in progress)

The goal: sign in, add your own domains, have them checked regularly, and get an email when something changes. Done so far: sign-in and "My domains", at <https://linke090605.github.io/pq-ready/app/>, and a check service that measures any website on the spot (see below; it appears on the page once it is deployed). Scheduled checks and email alerts are not built yet.

- The page is `app.html`, `app.css` and `app.js` in `pqready/page/`. The `site` command builds it into `_site/app/index.html`, only when `site.config.json` exists in the project root.
- Accounts and data live in Supabase. Tables and access rules are in `supabase/schema.sql`.
- Invite-only: only email addresses in the `invites` table can add domains, at most 20 per account.

Who can see or change which rows is decided by the database's row-level security policies, not by the page. `tests/test_schema.py` starts a temporary PostgreSQL and tries the rules one by one. These tests are skipped on a computer without PostgreSQL.

Setup:

1. Create a project at supabase.com.
2. Run `supabase/schema.sql` in the SQL Editor.
3. In the Table Editor, add the allowed email addresses to the `invites` table, in lowercase.
4. On GitHub, under Settings → Developer settings → OAuth Apps, register an app. Homepage URL is the site's address. Authorization callback URL is `https://<project-ref>.supabase.co/auth/v1/callback`.
5. In Supabase, under Authentication → Sign In / Providers → GitHub, turn it on and enter the Client ID and Client Secret from the previous step.
6. In Supabase, under Authentication → URL Configuration, set both Site URL and Redirect URLs to `https://linke090605.github.io/pq-ready/app/`, including the final slash.
7. Copy `site.config.example.json` to `site.config.json`, fill in the project URL and the publishable key, commit and push.

Only the publishable key may go into `site.config.json`. It is public by design, and the rules above limit what it can do. A secret key (or a legacy service_role key) bypasses every rule: with one in the file, the `site` command refuses to build the pages.

The page talks to the database through Supabase's official browser library (MIT licence). The file is kept in `pqready/page/vendor/` and is not loaded from another site, and the `site` command verifies its checksum.

### Check service

A signed-in person who is on the beta list enters a public domain on the "My domains" page and gets it measured on the spot. The result looks the same as a site's details on the public page.

- One endpoint: `POST /v1/check` with the body `{"host": "example.com"}` and the sign-in token in the request header. The code is in `pqready/service.py`.
- Who may use it: the service calls the database function `is_invited()` with the caller's own token. The database rejects a forged token and returns false for someone who is not on the list. The service holds only the publishable key, has no key that bypasses access rules, and writes nothing to the database.
- What it measures: only websites on the public internet (`pqready/guard.py`). Before every connection it checks all addresses the name resolves to and connects to none that are private, loopback or internal to a cloud platform. It connects only to ports 443 and 80, and it connects to the addresses it checked without resolving the name a second time.
- How much: 10 checks a minute and 200 a day per person, the same website is not measured again within 10 minutes, at most 3 websites are measured at once, and one check waits at most 1 minute.
- Who may call it: in a browser, only this project's pages (CORS allows only `https://linke090605.github.io`).

To try it on your own computer:

```bash
python -m pqready serve
curl http://127.0.0.1:8080/healthz
```

In production it is a container (`Dockerfile`: Debian 13, Python 3.14, OpenSSL 3.5, gunicorn, not running as root). After each push, `.github/workflows/image.yml` runs the tests, builds the image, starts it and tries it, and only then pushes it to `ghcr.io/linke090605/pq-ready`. The container runs on Azure Container Apps and scales to zero when idle. The service does not run inside GitHub Actions: GitHub's terms do not allow using Actions as a server, so Actions only tests and publishes the image here.

Once it is deployed, put the service address into `api_url` in `site.config.json` (just `https://hostname`) and push. The "My domains" page then shows a "Check" button, and the page's content security policy allows that one extra address and nothing else.

## Responsible use

It only does what a browser visit does: it requests the home page (headers only, following at most 5 redirects) and makes a few ordinary TLS handshakes per site. No vulnerability scanning, no port scanning, no internal networks, and at least 1 second between sites.

The check service has more limits, because its users decide what gets measured: only invited people can use it, it measures only websites on the public internet, each person is rate limited, and the same website is measured at most once in 10 minutes.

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
  site.py       builds the public page
  page/         templates, styles and scripts (page.* is the public page, app.* is "My domains", detail.js is the result display both share)
  doctor.py     environment self-check
  guard.py      safety check for the check service: public addresses only
  service.py    the check service: a signed-in person measures a website on the spot
  wsgi.py       entry point of the check service in production
tests/          tests and the local test server script
targets/        site lists: sample.txt (8 sites), sites50.txt (50 sites), survey.txt (269 sites, with the source and selection rule for each category)
history/        results of the weekly automated scans, one file each
docs/latest/    report from the latest automated scan
docs/sample/    sample report
.github/workflows/weekly-scan.yml   the weekly automated scan
.github/workflows/site.yml          publishes the public page
.github/workflows/image.yml         runs all tests, builds and publishes the check service's container image
supabase/schema.sql                 tables and access rules for the monitoring service
site.config.example.json            what the monitoring config looks like (copy to site.config.json and fill in)
Dockerfile, gunicorn.conf.py        the check service's container image and how it runs
requirements-server.txt             packages installed in the container, with checksums (generated from requirements-server.in)
```

## About

This is a hackathon project. The code and tests were written by Claude, Anthropic's AI assistant. The author ran the manual experiments, the tests and the scans, and is responsible for the conclusions and the demo.
