# PQ-Ready scan report

Scan time: 2026-12-28 23:48 to 23:56 (UTC)

269 sites scanned: 269 measured, 0 not measured.

## Summary

- **Post-quantum key exchange**: 182 / 269 (68%) complete a handshake with a post-quantum hybrid group.
- **TLS 1.3**: 228 / 269 (85%) support it.
- **Grades**: 84 A, 98 B, 2 C, 85 D; average score 67.
- **Categories**: post-quantum key exchange is most common in Finance (47 / 50) and least common in Chinese sites (7 / 50).
- **CDNs and hosting platforms**: the platform was recognized for 217 / 269 sites. On the largest ones, the sites with post-quantum key exchange are Akamai 63 / 69, Cloudflare 33 / 35, CloudFront 31 / 31, Fastly 20 / 25. On these platforms every site that has TLS 1.3 also has post-quantum key exchange.
- **Default handshake**: when the client does not insist on post-quantum groups and connects like a browser, 181 / 269 (67%) negotiate a post-quantum hybrid group.
- **Certificates**: of 269 certificate public keys, 198 are RSA, 71 are elliptic curve. None uses a post-quantum signature algorithm. Post-quantum key exchange does not make the certificate post-quantum.

## Grades

![Grades](grades.en.png)

| Grade | Score | Sites |
| --- | --- | --- |
| A | ≥ 85 | 84 |
| B | 65–84 | 98 |
| C | 40–64 | 2 |
| D | < 40 | 85 |

## Support by check

![Support by check](support.en.png)

| Check | Sites | Share |
| --- | --- | --- |
| TLS 1.3 | 228 / 269 | 85% |
| Post-quantum key exchange (hybrid group) | 182 / 269 | 68% |
| Certificate lifetime ≤ 100 days | 74 / 269 | 28% |
| Strong certificate key (EC ≥ 256 bits or RSA ≥ 3072 bits) | 77 / 269 | 29% |

## By category

![By category](categories.en.png)

| Category | Sites | Average score | TLS 1.3 | Post-quantum key exchange |
| --- | --- | --- | --- | --- |
| Global top sites | 47 | 74 | 44 / 47 | 36 / 47 |
| Finance | 50 | 80 | 47 / 50 | 47 / 50 |
| Universities | 72 | 68 | 58 / 72 | 48 / 72 |
| US government | 50 | 77 | 46 / 50 | 44 / 50 |
| Chinese sites | 50 | 32 | 33 / 50 | 7 / 50 |

## CDNs and hosting platforms

When a site sits behind a CDN, the CDN is the party that does the handshake. Platforms are recognized from the name DNS finally points to and from response headers. Unrecognized sites mostly run their own servers.

![CDNs and hosting platforms](platforms.en.png)

| Platform | Sites | TLS 1.3 | Post-quantum key exchange |
| --- | --- | --- | --- |
| Akamai | 69 | 63 / 69 | 63 / 69 |
| Cloudflare | 35 | 33 / 35 | 33 / 35 |
| CloudFront | 31 | 31 / 31 | 31 / 31 |
| Fastly | 25 | 20 / 25 | 20 / 25 |
| Alibaba Cloud | 11 | 9 / 11 | 1 / 11 |
| Tencent Cloud | 8 | 4 / 8 | 0 / 8 |
| Wangsu | 8 | 7 / 8 | 0 / 8 |
| Azure | 7 | 7 / 7 | 4 / 7 |
| Imperva | 5 | 5 / 5 | 5 / 5 |
| Google | 4 | 4 / 4 | 4 / 4 |
| Meta | 3 | 3 / 3 | 3 / 3 |
| WordPress VIP | 3 | 3 / 3 | 3 / 3 |
| Other platforms | 8 | 5 / 8 | 2 / 8 |
| Not recognized | 52 | 34 / 52 | 13 / 52 |

## Handshake details

The key-exchange group the server picks when the client connects like a browser (the ClientHello carries both a post-quantum and a classical key):

| Key-exchange group | Kind | Sites |
| --- | --- | --- |
| X25519MLKEM768 | post-quantum hybrid | 181 |
| X25519 | classical | 43 |
| P-384 | classical | 2 |
| P-256 | classical | 2 |

Sites that support a post-quantum hybrid group but pick a classical group in a default handshake (1): purdue.edu.

The algorithm the server signs the handshake with to prove its identity:

| Handshake signature algorithm | Sites |
| --- | --- |
| rsa_pss_rsae_sha256 | 163 |
| ecdsa_secp256r1_sha256 | 60 |
| ecdsa_secp384r1_sha384 | 5 |

All of them are classical (RSA or elliptic curve). No site uses a post-quantum signature. Key exchange is migrating; signatures have not started.

## Certificates

Industry rules are lowering the maximum certificate lifetime in steps: 200 days, 100 days, 47 days. A shorter lifetime makes the later switch to post-quantum certificates easier.

![Certificate lifetime](lifetimes.en.png)

| Lifetime (days) | Certificates |
| --- | --- |
| ≤ 47 | 6 |
| 48–100 | 68 |
| 101–200 | 170 |
| 201–398 | 25 |
| > 398 | 0 |

| Certificate public key | Certificates |
| --- | --- |
| RSA 2048 | 192 |
| EC 256 | 66 |
| RSA 4096 | 5 |
| EC 384 | 5 |
| RSA 3072 | 1 |

## Trend

![Trend](trend.en.png)

| Scan date | Sites measured | TLS 1.3 | Post-quantum key exchange | Average score |
| --- | --- | --- | --- | --- |
| 2026-12-14 | 269 | 225 / 269 (84%) | 179 / 269 (67%) | 66 |
| 2026-12-15 | 269 | 225 / 269 (84%) | 180 / 269 (67%) | 66 |
| 2026-12-21 | 269 | 229 / 269 (85%) | 181 / 269 (67%) | 66 |
| 2026-12-28 | 269 | 228 / 269 (85%) | 182 / 269 (68%) | 67 |

## Notable sites

- **Highest score 95**: www.google.com, www.cloudflare.com, www.facebook.com, www.wikipedia.org, youtube.com, chatgpt.com and others (41 in total)
- **Lowest score 5**: cmu.edu, va.gov, www.mgtv.com, www.ifeng.com
- **Needs review (1)**: a step could not be measured, and that check counts as unsupported.
    - www.sjtu.edu.cn: post-quantum handshake: 8017B19A227F0000:error:0A00006C:SSL routines:tls_parse_stoc_key_share:bad key share:../ssl/statem/extensions_clnt.c:1933:

## All results

| Site | Category | Score | Grade | TLS 1.3 | Post-quantum key exchange | Certificate key | Certificate lifetime | Platform |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| asu.edu → www.asu.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| brown.edu → www.brown.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 59 days | Cloudflare |
| caltech.edu → www.caltech.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| canva.com → www.canva.com | Global top sites | 95 | A | ✓ | ✓ | RSA 2048 | 45 days | Cloudflare |
| census.gov → www.census.gov | US government | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| chatgpt.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| claude.ai | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| discord.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 59 days | Cloudflare |
| drew.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| emory.edu → www.emory.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days |  |
| fandom.com → www.fandom.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| fbi.gov → www.fbi.gov | US government | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| flagstar.com → www.flagstar.com | Finance | 95 | A | ✓ | ✓ | EC 256 | 59 days | Cloudflare |
| jhu.edu | Universities | 95 | A | ✓ | ✓ | EC 384 | 90 days | Cloudflare |
| rice.edu → www.rice.edu | Universities | 95 | A | ✓ | ✓ | RSA 2048 | 30 days | Fastly |
| stonybrook.edu → www.stonybrook.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 59 days | Cloudflare |
| twin-cities.umn.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| ucsc.edu → www.ucsc.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| uiowa.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| umb.com → www.umb.com | Finance | 95 | A | ✓ | ✓ | EC 256 | 90 days | Akamai |
| umd.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| umich.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| uoregon.edu → www.uoregon.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| westernalliancebancorporation.com → www.westernalliancebancorporation.com | Finance | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| whatsapp.com → www.whatsapp.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 91 days | Meta |
| www.berkeley.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 59 days | Cloudflare |
| www.cloudflare.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 59 days | Cloudflare |
| www.coinbase.com | Finance | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| www.columbia.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 89 days | Cloudflare |
| www.facebook.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 91 days | Meta |
| www.google.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 84 days | Google |
| www.harvard.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | WordPress VIP |
| www.nasa.gov | US government | 95 | A | ✓ | ✓ | EC 384 | 90 days | WordPress VIP |
| www.nist.gov | US government | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| www.princeton.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Cloudflare |
| www.stanford.edu | Universities | 95 | A | ✓ | ✓ | EC 256 | 90 days | Netlify |
| www.tsinghua.edu.cn | Chinese sites | 95 | A | ✓ | ✓ | RSA 4096 | 90 days |  |
| www.whitehouse.gov | US government | 95 | A | ✓ | ✓ | EC 256 | 90 days | WordPress VIP |
| www.wikipedia.org | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 90 days |  |
| yahoo.com → www.yahoo.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 52 days |  |
| youtube.com → www.youtube.com | Global top sites | 95 | A | ✓ | ✓ | EC 256 | 84 days | Google |
| arizona.edu → www.arizona.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| buffalo.edu → www.buffalo.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Akamai |
| cancer.gov → www.cancer.gov | US government | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Akamai |
| case.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| forecast.weather.gov | US government | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Akamai |
| gatech.edu → www.gatech.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| georgetown.edu → www.georgetown.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| instagram.com → www.instagram.com | Global top sites | 90 | A | ✓ | ✓ | RSA 2048 | 91 days | Meta |
| missouri.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| msu.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Imperva |
| pnfp.com → www.pnfp.com | Finance | 90 | A | ✓ | ✓ | RSA 2048 | 90 days |  |
| tulane.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| ucdavis.edu → www.ucdavis.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| ucr.edu → www.ucr.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| ucsb.edu → www.ucsb.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| unc.edu → www.unc.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| upenn.edu → www.upenn.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| usc.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| utexas.edu → www.utexas.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| washu.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Fastly |
| welcome.miami.edu | Universities | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Akamai |
| www.irs.gov | US government | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Akamai |
| www.usa.gov | US government | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | CloudFront |
| x.com | Global top sites | 90 | A | ✓ | ✓ | RSA 2048 | 90 days | Cloudflare |
| associatedbank.com → www.associatedbank.com | Finance | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| bing.com → www.bing.com | Global top sites | 88 | A | ✓ | ✓ | EC 256 | 198 days | Akamai |
| bny.com → www.bny.com | Finance | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| dzen.ru | Global top sites | 88 | A | ✓ | ✓ | EC 256 | 199 days |  |
| epa.gov → www.epa.gov | US government | 88 | A | ✓ | ✓ | RSA 4096 | 188 days | CloudFront |
| esta.cbp.dhs.gov | US government | 88 | A | ✓ | ✓ | EC 256 | 180 days | Akamai |
| fda.gov → www.fda.gov | US government | 88 | A | ✓ | ✓ | EC 256 | 198 days | Akamai |
| firstcitizens.com → www.firstcitizens.com | Finance | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| firsthorizon.com → www.firsthorizon.com | Finance | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| huntington.com → www.huntington.com | Finance | 88 | A | ✓ | ✓ | EC 384 | 199 days | Akamai |
| ozon.ru | Global top sites | 88 | A | ✓ | ✓ | RSA 4096 | 199 days |  |
| sec.gov → www.sec.gov | US government | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| tiktok.com → www.tiktok.com | Global top sites | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| weather.com | Global top sites | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| wisc.edu → www.wisc.edu | Universities | 88 | A | ✓ | ✓ | EC 384 | 198 days | CloudFront |
| www.bytedance.com | Chinese sites | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| www.cisa.gov | US government | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| www.goldmansachs.com | Finance | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| www.iqiyi.com | Chinese sites | 88 | A | ✓ | ✓ | EC 256 | 199 days | Akamai |
| 53.com → www.53.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| ally.com → www.ally.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| americanexpress.com → www.americanexpress.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| archives.gov → www.archives.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| bls.gov → www.bls.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| bmo.com → www.bmo.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 185 days | Akamai |
| booking.com → www.booking.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| bop.gov → www.bop.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| brave.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| cbp.gov → www.cbp.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| citizensbank.com → www.citizensbank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| cms.gov → www.cms.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | Akamai |
| cnb.com → www.cnb.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| columbiabank.com → www.columbiabank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Cloudflare |
| cornell.edu → www.cornell.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 182 days | Azure |
| dol.gov → www.dol.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| duckduckgo.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days |  |
| earthquake.usgs.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 180 days | CloudFront |
| eastwestbank.com → www.eastwestbank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| ebay.com → www.ebay.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| energy.gov → www.energy.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| frostbank.com → www.frostbank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Imperva |
| healthcare.gov → www.healthcare.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| home.treasury.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| imdb.com → www.imdb.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| justice.gov → www.justice.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| key.com → www.key.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| linkedin.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 183 days | Google |
| medicare.gov → www.medicare.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| medlineplus.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| mtb.com → www.mtb.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| naver.com → www.naver.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| ncbi.nlm.nih.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | Google |
| nd.edu → www.nd.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | AWS |
| nhtsa.gov → www.nhtsa.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| noaa.gov → www.noaa.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| nps.gov → www.nps.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| nsopw.gov → www.nsopw.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Cloudflare |
| nytimes.com → www.nytimes.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Fastly |
| oldnational.com → www.oldnational.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Cloudflare |
| osha.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| osu.edu → www.osu.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| pinterest.com → www.pinterest.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 136 days | Akamai |
| pnc.com → www.pnc.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| psu.edu → www.psu.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| purdue.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 197 days |  |
| regions.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Imperva |
| roblox.com → www.roblox.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days |  |
| sam.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| samsung.com → www.samsung.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| santanderbank.com → www.santanderbank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| secure.login.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| sofi.com → www.sofi.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | Cloudflare |
| statestreet.com → www.statestreet.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| studentaid.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| t.me | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 198 days |  |
| tamu.edu → www.tamu.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| td.com → www.td.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| tools.usps.com | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| truist.com → www.truist.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| tsa.gov → www.tsa.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| tsp.gov → www.tsp.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| twitch.tv → www.twitch.tv | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | Fastly |
| ubs.com → www.ubs.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| uchicago.edu → www.uchicago.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 182 days | Azure |
| ucla.edu → www.ucla.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| us.cibc.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| uscis.gov → www.uscis.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| valley.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Fastly |
| vanderbilt.edu → www.vanderbilt.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| websterbank.com → www.websterbank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Cloudflare |
| www.amazon.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| www.apple.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 182 days | Akamai |
| www.bankofamerica.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| www.bilibili.com | Chinese sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days |  |
| www.cdc.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Azure |
| www.chase.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| www.douban.com | Chinese sites | 83 | B | ✓ | ✓ | RSA 2048 | 199 days |  |
| www.fidelity.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| www.nasdaq.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| www.nyu.edu | Universities | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| www.paypal.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Fastly |
| www.reddit.com | Global top sites | 83 | B | ✓ | ✓ | RSA 2048 | 180 days | Fastly |
| www.schwab.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| www.ssa.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| www.state.gov | US government | 83 | B | ✓ | ✓ | RSA 2048 | 198 days | CloudFront |
| www.us.hsbc.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | CloudFront |
| www.wellsfargo.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Akamai |
| zionsbank.com → www.zionsbank.com | Finance | 83 | B | ✓ | ✓ | RSA 2048 | 199 days | Imperva |
| capitalone.com → www.capitalone.com | Finance | 80 | B | ✓ | ✓ | EC 256 | 365 days | Akamai |
| www.ctrip.com | Chinese sites | 80 | B | ✓ | ✓ | EC 256 | 366 days | Akamai |
| bokfinancial.com → www.bokfinancial.com | Finance | 75 | B | ✓ | ✓ | RSA 2048 | 375 days | Imperva |
| bu.edu → www.bu.edu | Universities | 75 | B | ✓ | ✓ | RSA 2048 | 366 days | CloudFront |
| fs.usda.gov → www.fs.usda.gov | US government | 75 | B | ✓ | ✓ | RSA 2048 | 397 days | Azure |
| northerntrust.com → www.northerntrust.com | Finance | 75 | B | ✓ | ✓ | RSA 2048 | 365 days | Akamai |
| usbank.com → www.usbank.com | Finance | 75 | B | ✓ | ✓ | RSA 2048 | 397 days | Akamai |
| www.aliyun.com | Chinese sites | 75 | B | ✓ | ✓ | RSA 2048 | 397 days | Alibaba Cloud |
| www.microsoft.com | Global top sites | 75 | B | ✓ | ✓ | RSA 2048 | 360 days | Akamai |
| github.com | Global top sites | 45 | C | ✓ | ✗ | EC 256 | 90 days |  |
| washington.edu → www.washington.edu | Universities | 45 | C | ✓ | ✗ | EC 256 | 90 days |  |
| duke.edu → www.duke.edu | Universities | 38 | D | ✓ | ✗ | RSA 4096 | 199 days |  |
| ku.edu | Universities | 38 | D | ✓ | ✗ | EC 384 | 199 days |  |
| www.amap.com | Chinese sites | 38 | D | ✓ | ✗ | EC 256 | 194 days | Alibaba Cloud |
| www.sjtu.edu.cn | Chinese sites | 38 | D | ✓ | ✗ | EC 256 | 199 days |  |
| www.taobao.com | Chinese sites | 38 | D | ✓ | ✗ | EC 256 | 198 days | Alibaba Cloud |
| www.tmall.com | Chinese sites | 38 | D | ✓ | ✗ | EC 256 | 198 days | Alibaba Cloud |
| yandex.ru | Global top sites | 38 | D | ✓ | ✗ | EC 256 | 199 days |  |
| cloud.tencent.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 187 days | Tencent Cloud |
| ecfr.gov | US government | 33 | D | ✓ | ✗ | RSA 2048 | 198 days |  |
| federalregister.gov | US government | 33 | D | ✓ | ✗ | RSA 2048 | 198 days |  |
| gwu.edu | Universities | 33 | D | ✓ | ✗ | RSA 2048 | 197 days |  |
| illinois.edu | Universities | 33 | D | ✓ | ✗ | RSA 2048 | 197 days |  |
| iu.edu | Universities | 33 | D | ✓ | ✗ | RSA 2048 | 197 days |  |
| m365.cloud.microsoft | Global top sites | 33 | D | ✓ | ✗ | RSA 2048 | 198 days | Azure |
| outlook.live.com | Global top sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Azure |
| temu.com → www.temu.com | Global top sites | 33 | D | ✓ | ✗ | RSA 2048 | 198 days |  |
| uab.edu → www.uab.edu | Universities | 33 | D | ✓ | ✗ | RSA 2048 | 199 days |  |
| usf.edu → www.usf.edu | Universities | 33 | D | ✓ | ✗ | RSA 2048 | 197 days | Azure |
| virginia.edu → www.virginia.edu | Universities | 33 | D | ✓ | ✗ | RSA 2048 | 197 days |  |
| vk.ru | Global top sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days |  |
| www.163.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Alibaba Cloud |
| www.alipay.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Alibaba Cloud |
| www.beijing.gov.cn | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Knownsec |
| www.cctv.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Wangsu |
| www.douyin.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Alibaba Cloud |
| www.gov.cn | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 198 days | Baishan Cloud |
| www.jd.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 197 days | Wangsu |
| www.mfa.gov.cn | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Wangsu |
| www.mi.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Wangsu |
| www.pbc.gov.cn | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Wangsu |
| www.people.com.cn | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Wangsu |
| www.pinduoduo.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days |  |
| www.qq.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Tencent Cloud |
| www.zhihu.com | Chinese sites | 33 | D | ✓ | ✗ | RSA 2048 | 199 days | Tencent Cloud |
| yahoo.co.jp → www.yahoo.co.jp | Global top sites | 33 | D | ✓ | ✗ | RSA 2048 | 198 days |  |
| www.netflix.com | Global top sites | 30 | D | ✓ | ✗ | EC 256 | 365 days |  |
| colorado.edu → www.colorado.edu | Universities | 25 | D | ✗ | ✗ | RSA 2048 | 30 days | Fastly |
| home.dartmouth.edu | Universities | 25 | D | ✗ | ✗ | EC 256 | 90 days | Cloudflare |
| pitt.edu → www.pitt.edu | Universities | 25 | D | ✗ | ✗ | RSA 2048 | 30 days | Fastly |
| southstatebank.com → www.southstatebank.com | Finance | 25 | D | ✗ | ✗ | EC 256 | 90 days | Cloudflare |
| tufts.edu → www.tufts.edu | Universities | 25 | D | ✗ | ✗ | RSA 2048 | 30 days | Fastly |
| ufl.edu → www.ufl.edu | Universities | 25 | D | ✓ | ✗ | RSA 2048 | 397 days |  |
| www.58.com | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 397 days |  |
| www.fudan.edu.cn | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 397 days |  |
| www.icbc.com.cn | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 365 days | Wangsu |
| www.sina.com.cn | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 395 days | Alibaba Cloud |
| www.thepaper.cn | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 397 days | Baidu |
| www.xiaohongshu.com | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 395 days | Tencent Cloud |
| www.yale.edu | Universities | 25 | D | ✗ | ✗ | RSA 2048 | 30 days | Fastly |
| www.zju.edu.cn | Chinese sites | 25 | D | ✓ | ✗ | RSA 2048 | 393 days | Alibaba Cloud |
| mail.ru | Global top sites | 20 | D | ✗ | ✗ | RSA 2048 | 90 days |  |
| aliexpress.com | Global top sites | 18 | D | ✗ | ✗ | EC 256 | 198 days |  |
| weibo.com | Chinese sites | 18 | D | ✗ | ✗ | EC 256 | 199 days |  |
| brandeis.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 198 days | AWS |
| globo.com → www.globo.com | Global top sites | 13 | D | ✗ | ✗ | RSA 2048 | 189 days |  |
| gsaadvantage.gov | US government | 13 | D | ✗ | ✗ | RSA 2048 | 199 days |  |
| morganstanley.com → www.morganstanley.com | Finance | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Akamai |
| northwestern.edu → www.northwestern.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 197 days |  |
| opm.gov → www.opm.gov | US government | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Akamai |
| rochester.edu → www.rochester.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 199 days |  |
| uci.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 198 days |  |
| ucsd.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 198 days |  |
| usajobs.gov → www.usajobs.gov | US government | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Akamai |
| utah.edu → www.utah.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 199 days |  |
| www.12306.cn | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 198 days | Wangsu |
| www.1688.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Alibaba Cloud |
| www.baidu.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Baidu |
| www.boc.cn | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days |  |
| www.ccb.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days |  |
| www.citi.com | Finance | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Akamai |
| www.cmbchina.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days |  |
| www.huawei.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 191 days | Akamai |
| www.kuaishou.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 184 days |  |
| www.meituan.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Tencent Cloud |
| www.mit.edu | Universities | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Akamai |
| www.news.cn | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Baishan Cloud |
| www.shanghai.gov.cn | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 198 days |  |
| www.sohu.com | Chinese sites | 13 | D | ✗ | ✗ | RSA 2048 | 199 days | Tencent Cloud |
| www.pku.edu.cn | Chinese sites | 10 | D | ✗ | ✗ | RSA 3072 | 393 days |  |
| www.rutgers.edu | Universities | 10 | D | ✗ | ✗ | RSA 4096 | 366 days |  |
| www.youku.com | Chinese sites | 10 | D | ✗ | ✗ | EC 256 | 397 days | Alibaba Cloud |
| cmu.edu → www.cmu.edu | Universities | 5 | D | ✗ | ✗ | RSA 2048 | 397 days | Fastly |
| va.gov → www.va.gov | US government | 5 | D | ✗ | ✗ | RSA 2048 | 395 days |  |
| www.ifeng.com | Chinese sites | 5 | D | ✗ | ✗ | RSA 2048 | 396 days | Tencent Cloud |
| www.mgtv.com | Chinese sites | 5 | D | ✗ | ✗ | RSA 2048 | 365 days | Tencent Cloud |

## Notes

- When a listed hostname redirects between X and www.X (a root domain to its www host), the host it lands on is measured. Redirects to any other hostname are not followed.
- For a site behind a CDN, the result describes the CDN edge, not necessarily the site's own servers.
- A result describes one moment, seen from the network the scan ran on. Many sites send visitors to different servers by location, so a scan from elsewhere can differ.
- "Post-quantum key exchange" means a TLS 1.3 handshake completes with a post-quantum hybrid group (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024). It protects against "harvest now, decrypt later". It says nothing about the certificate or the handshake signature; see the certificate key column for that.
- Scoring: post-quantum key exchange 50 points, TLS 1.3 20, certificate lifetime up to 20, certificate key up to 10. A ≥ 85, B 65–84, C 40–64, D < 40.
