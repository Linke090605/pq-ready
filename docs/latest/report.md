# PQ-Ready 扫描报告

扫描时间：2026-12-28 23:48 到 23:56（UTC）

共扫描 269 个网站，269 个测出了结果，0 个没测成。

## 摘要

- **后量子密钥交换**：182 / 269（68%）能用后量子混合组完成握手。
- **TLS 1.3**：228 / 269（85%）支持。
- **等级**：A 84 个，B 98 个，C 2 个，D 85 个；平均 67 分。
- **分类**：后量子密钥交换支持率最高的是金融（47 / 50），最低的是中国网站（7 / 50）。
- **CDN 和托管平台**：217 / 269 个网站认出了平台。网站最多的几家，后量子支持数是 Akamai 63 / 69、Cloudflare 33 / 35、CloudFront 31 / 31、Fastly 20 / 25。这几家上开了 TLS 1.3 的网站全部支持后量子。
- **默认握手**：不特意只给后量子组、像浏览器那样握手时，181 / 269（67%）协商出的就是后量子混合组。
- **证书**：269 张证书的公钥，RSA 198 张，椭圆曲线 71 张，没有后量子签名算法。支持后量子密钥交换，不等于证书签名已经是后量子的。

## 等级分布

![等级分布](grades.png)

| 等级 | 分数 | 网站数 |
| --- | --- | --- |
| A | ≥ 85 | 84 |
| B | 65–84 | 98 |
| C | 40–64 | 2 |
| D | < 40 | 85 |

## 各项支持率

![各项支持率](support.png)

| 检测项 | 支持的网站 | 比例 |
| --- | --- | --- |
| TLS 1.3 | 228 / 269 | 85% |
| 后量子密钥交换（混合组） | 182 / 269 | 68% |
| 证书有效期 ≤ 100 天 | 74 / 269 | 28% |
| 证书密钥达标（EC ≥ 256 位或 RSA ≥ 3072 位） | 77 / 269 | 29% |

## 分类对比

![分类对比](categories.png)

| 分类 | 网站数 | 平均分 | TLS 1.3 | 后量子密钥交换 |
| --- | --- | --- | --- | --- |
| 全球热门 | 47 | 74 | 44 / 47 | 36 / 47 |
| 金融 | 50 | 80 | 47 / 50 | 47 / 50 |
| 大学 | 72 | 68 | 58 / 72 | 48 / 72 |
| 美国政府 | 50 | 77 | 46 / 50 | 44 / 50 |
| 中国网站 | 50 | 32 | 33 / 50 | 7 / 50 |

## CDN 和托管平台

网站放在 CDN 后面时，和访问者握手的是 CDN。平台是按 DNS 最终指向的名字和响应头认的，认不出来的多半是自己搭的服务器。

![CDN 和托管平台](platforms.png)

| 平台 | 网站数 | TLS 1.3 | 后量子密钥交换 |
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
| 其他平台 | 8 | 5 / 8 | 2 / 8 |
| 没认出来 | 52 | 34 / 52 | 13 / 52 |

## 握手细节

像浏览器那样握手（ClientHello 里同时带后量子和传统两种密钥）时，服务器选了哪个密钥交换组：

| 密钥交换组 | 种类 | 网站数 |
| --- | --- | --- |
| X25519MLKEM768 | 后量子混合 | 181 |
| X25519 | 传统 | 43 |
| P-384 | 传统 | 2 |
| P-256 | 传统 | 2 |

有 1 个网站支持后量子混合组，但默认握手时选的是传统组：purdue.edu。

握手时服务器用来签名、证明身份的算法：

| 握手签名算法 | 网站数 |
| --- | --- |
| rsa_pss_rsae_sha256 | 163 |
| ecdsa_secp256r1_sha256 | 60 |
| ecdsa_secp384r1_sha384 | 5 |

全部是传统算法（RSA 或椭圆曲线），没有一个用后量子签名。密钥交换已经在迁移，签名还没有开始。

## 证书

行业规则正在分步缩短证书有效期的上限：200 天、100 天、47 天。有效期越短，换成后量子证书时越容易。

![证书有效期](lifetimes.png)

| 有效期（天） | 证书数 |
| --- | --- |
| ≤ 47 | 6 |
| 48–100 | 68 |
| 101–200 | 170 |
| 201–398 | 25 |
| > 398 | 0 |

| 证书公钥 | 证书数 |
| --- | --- |
| RSA 2048 | 192 |
| EC 256 | 66 |
| RSA 4096 | 5 |
| EC 384 | 5 |
| RSA 3072 | 1 |

## 趋势

![趋势](trend.png)

| 扫描日期 | 测出结果的网站 | TLS 1.3 | 后量子密钥交换 | 平均分 |
| --- | --- | --- | --- | --- |
| 2026-12-14 | 269 | 225 / 269（84%） | 179 / 269（67%） | 66 |
| 2026-12-15 | 269 | 225 / 269（84%） | 180 / 269（67%） | 66 |
| 2026-12-21 | 269 | 229 / 269（85%） | 181 / 269（67%） | 66 |
| 2026-12-28 | 269 | 228 / 269（85%） | 182 / 269（68%） | 67 |

## 典型案例

- **最高分 95**：www.google.com、www.cloudflare.com、www.facebook.com、www.wikipedia.org、youtube.com、chatgpt.com 等 41 个
- **最低分 5**：cmu.edu、va.gov、www.mgtv.com、www.ifeng.com
- **需要复查（1 个）**：有步骤没测成，那一项按不支持算。
    - www.sjtu.edu.cn：后量子握手：8017B19A227F0000:error:0A00006C:SSL routines:tls_parse_stoc_key_share:bad key share:../ssl/statem/extensions_clnt.c:1933:

## 全部结果

| 网站 | 分类 | 分数 | 等级 | TLS 1.3 | 后量子密钥交换 | 证书密钥 | 证书有效期 | 平台 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| asu.edu → www.asu.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| brown.edu → www.brown.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 59 天 | Cloudflare |
| caltech.edu → www.caltech.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| canva.com → www.canva.com | 全球热门 | 95 | A | ✓ | ✓ | RSA 2048 | 45 天 | Cloudflare |
| census.gov → www.census.gov | 美国政府 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| chatgpt.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| claude.ai | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| discord.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 59 天 | Cloudflare |
| drew.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| emory.edu → www.emory.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 |  |
| fandom.com → www.fandom.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| fbi.gov → www.fbi.gov | 美国政府 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| flagstar.com → www.flagstar.com | 金融 | 95 | A | ✓ | ✓ | EC 256 | 59 天 | Cloudflare |
| jhu.edu | 大学 | 95 | A | ✓ | ✓ | EC 384 | 90 天 | Cloudflare |
| rice.edu → www.rice.edu | 大学 | 95 | A | ✓ | ✓ | RSA 2048 | 30 天 | Fastly |
| stonybrook.edu → www.stonybrook.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 59 天 | Cloudflare |
| twin-cities.umn.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| ucsc.edu → www.ucsc.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| uiowa.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| umb.com → www.umb.com | 金融 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Akamai |
| umd.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| umich.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| uoregon.edu → www.uoregon.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| westernalliancebancorporation.com → www.westernalliancebancorporation.com | 金融 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| whatsapp.com → www.whatsapp.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 91 天 | Meta |
| www.berkeley.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 59 天 | Cloudflare |
| www.cloudflare.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 59 天 | Cloudflare |
| www.coinbase.com | 金融 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| www.columbia.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 89 天 | Cloudflare |
| www.facebook.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 91 天 | Meta |
| www.google.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 84 天 | Google |
| www.harvard.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | WordPress VIP |
| www.nasa.gov | 美国政府 | 95 | A | ✓ | ✓ | EC 384 | 90 天 | WordPress VIP |
| www.nist.gov | 美国政府 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| www.princeton.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Cloudflare |
| www.stanford.edu | 大学 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | Netlify |
| www.tsinghua.edu.cn | 中国网站 | 95 | A | ✓ | ✓ | RSA 4096 | 90 天 |  |
| www.whitehouse.gov | 美国政府 | 95 | A | ✓ | ✓ | EC 256 | 90 天 | WordPress VIP |
| www.wikipedia.org | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 90 天 |  |
| yahoo.com → www.yahoo.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 52 天 |  |
| youtube.com → www.youtube.com | 全球热门 | 95 | A | ✓ | ✓ | EC 256 | 84 天 | Google |
| arizona.edu → www.arizona.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| buffalo.edu → www.buffalo.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Akamai |
| cancer.gov → www.cancer.gov | 美国政府 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Akamai |
| case.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| forecast.weather.gov | 美国政府 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Akamai |
| gatech.edu → www.gatech.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| georgetown.edu → www.georgetown.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| instagram.com → www.instagram.com | 全球热门 | 90 | A | ✓ | ✓ | RSA 2048 | 91 天 | Meta |
| missouri.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| msu.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Imperva |
| pnfp.com → www.pnfp.com | 金融 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 |  |
| tulane.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| ucdavis.edu → www.ucdavis.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| ucr.edu → www.ucr.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| ucsb.edu → www.ucsb.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| unc.edu → www.unc.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| upenn.edu → www.upenn.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| usc.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| utexas.edu → www.utexas.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| washu.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Fastly |
| welcome.miami.edu | 大学 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Akamai |
| www.irs.gov | 美国政府 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Akamai |
| www.usa.gov | 美国政府 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | CloudFront |
| x.com | 全球热门 | 90 | A | ✓ | ✓ | RSA 2048 | 90 天 | Cloudflare |
| associatedbank.com → www.associatedbank.com | 金融 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| bing.com → www.bing.com | 全球热门 | 88 | A | ✓ | ✓ | EC 256 | 198 天 | Akamai |
| bny.com → www.bny.com | 金融 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| dzen.ru | 全球热门 | 88 | A | ✓ | ✓ | EC 256 | 199 天 |  |
| epa.gov → www.epa.gov | 美国政府 | 88 | A | ✓ | ✓ | RSA 4096 | 188 天 | CloudFront |
| esta.cbp.dhs.gov | 美国政府 | 88 | A | ✓ | ✓ | EC 256 | 180 天 | Akamai |
| fda.gov → www.fda.gov | 美国政府 | 88 | A | ✓ | ✓ | EC 256 | 198 天 | Akamai |
| firstcitizens.com → www.firstcitizens.com | 金融 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| firsthorizon.com → www.firsthorizon.com | 金融 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| huntington.com → www.huntington.com | 金融 | 88 | A | ✓ | ✓ | EC 384 | 199 天 | Akamai |
| ozon.ru | 全球热门 | 88 | A | ✓ | ✓ | RSA 4096 | 199 天 |  |
| sec.gov → www.sec.gov | 美国政府 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| tiktok.com → www.tiktok.com | 全球热门 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| weather.com | 全球热门 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| wisc.edu → www.wisc.edu | 大学 | 88 | A | ✓ | ✓ | EC 384 | 198 天 | CloudFront |
| www.bytedance.com | 中国网站 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| www.cisa.gov | 美国政府 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| www.goldmansachs.com | 金融 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| www.iqiyi.com | 中国网站 | 88 | A | ✓ | ✓ | EC 256 | 199 天 | Akamai |
| 53.com → www.53.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| ally.com → www.ally.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| americanexpress.com → www.americanexpress.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| archives.gov → www.archives.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| bls.gov → www.bls.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| bmo.com → www.bmo.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 185 天 | Akamai |
| booking.com → www.booking.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| bop.gov → www.bop.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| brave.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| cbp.gov → www.cbp.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| citizensbank.com → www.citizensbank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| cms.gov → www.cms.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | Akamai |
| cnb.com → www.cnb.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| columbiabank.com → www.columbiabank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Cloudflare |
| cornell.edu → www.cornell.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 182 天 | Azure |
| dol.gov → www.dol.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| duckduckgo.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 |  |
| earthquake.usgs.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 180 天 | CloudFront |
| eastwestbank.com → www.eastwestbank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| ebay.com → www.ebay.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| energy.gov → www.energy.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| frostbank.com → www.frostbank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Imperva |
| healthcare.gov → www.healthcare.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| home.treasury.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| imdb.com → www.imdb.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| justice.gov → www.justice.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| key.com → www.key.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| linkedin.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 183 天 | Google |
| medicare.gov → www.medicare.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| medlineplus.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| mtb.com → www.mtb.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| naver.com → www.naver.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| ncbi.nlm.nih.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | Google |
| nd.edu → www.nd.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | AWS |
| nhtsa.gov → www.nhtsa.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| noaa.gov → www.noaa.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| nps.gov → www.nps.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| nsopw.gov → www.nsopw.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Cloudflare |
| nytimes.com → www.nytimes.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Fastly |
| oldnational.com → www.oldnational.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Cloudflare |
| osha.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| osu.edu → www.osu.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| pinterest.com → www.pinterest.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 136 天 | Akamai |
| pnc.com → www.pnc.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| psu.edu → www.psu.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| purdue.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 197 天 |  |
| regions.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Imperva |
| roblox.com → www.roblox.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 |  |
| sam.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| samsung.com → www.samsung.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| santanderbank.com → www.santanderbank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| secure.login.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| sofi.com → www.sofi.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | Cloudflare |
| statestreet.com → www.statestreet.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| studentaid.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| t.me | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 |  |
| tamu.edu → www.tamu.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| td.com → www.td.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| tools.usps.com | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| truist.com → www.truist.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| tsa.gov → www.tsa.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| tsp.gov → www.tsp.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| twitch.tv → www.twitch.tv | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | Fastly |
| ubs.com → www.ubs.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| uchicago.edu → www.uchicago.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 182 天 | Azure |
| ucla.edu → www.ucla.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| us.cibc.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| uscis.gov → www.uscis.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| valley.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Fastly |
| vanderbilt.edu → www.vanderbilt.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| websterbank.com → www.websterbank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Cloudflare |
| www.amazon.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| www.apple.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 182 天 | Akamai |
| www.bankofamerica.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| www.bilibili.com | 中国网站 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 |  |
| www.cdc.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Azure |
| www.chase.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| www.douban.com | 中国网站 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 |  |
| www.fidelity.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| www.nasdaq.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| www.nyu.edu | 大学 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| www.paypal.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Fastly |
| www.reddit.com | 全球热门 | 83 | B | ✓ | ✓ | RSA 2048 | 180 天 | Fastly |
| www.schwab.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| www.ssa.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| www.state.gov | 美国政府 | 83 | B | ✓ | ✓ | RSA 2048 | 198 天 | CloudFront |
| www.us.hsbc.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | CloudFront |
| www.wellsfargo.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Akamai |
| zionsbank.com → www.zionsbank.com | 金融 | 83 | B | ✓ | ✓ | RSA 2048 | 199 天 | Imperva |
| capitalone.com → www.capitalone.com | 金融 | 80 | B | ✓ | ✓ | EC 256 | 365 天 | Akamai |
| www.ctrip.com | 中国网站 | 80 | B | ✓ | ✓ | EC 256 | 366 天 | Akamai |
| bokfinancial.com → www.bokfinancial.com | 金融 | 75 | B | ✓ | ✓ | RSA 2048 | 375 天 | Imperva |
| bu.edu → www.bu.edu | 大学 | 75 | B | ✓ | ✓ | RSA 2048 | 366 天 | CloudFront |
| fs.usda.gov → www.fs.usda.gov | 美国政府 | 75 | B | ✓ | ✓ | RSA 2048 | 397 天 | Azure |
| northerntrust.com → www.northerntrust.com | 金融 | 75 | B | ✓ | ✓ | RSA 2048 | 365 天 | Akamai |
| usbank.com → www.usbank.com | 金融 | 75 | B | ✓ | ✓ | RSA 2048 | 397 天 | Akamai |
| www.aliyun.com | 中国网站 | 75 | B | ✓ | ✓ | RSA 2048 | 397 天 | Alibaba Cloud |
| www.microsoft.com | 全球热门 | 75 | B | ✓ | ✓ | RSA 2048 | 360 天 | Akamai |
| github.com | 全球热门 | 45 | C | ✓ | ✗ | EC 256 | 90 天 |  |
| washington.edu → www.washington.edu | 大学 | 45 | C | ✓ | ✗ | EC 256 | 90 天 |  |
| duke.edu → www.duke.edu | 大学 | 38 | D | ✓ | ✗ | RSA 4096 | 199 天 |  |
| ku.edu | 大学 | 38 | D | ✓ | ✗ | EC 384 | 199 天 |  |
| www.amap.com | 中国网站 | 38 | D | ✓ | ✗ | EC 256 | 194 天 | Alibaba Cloud |
| www.sjtu.edu.cn | 中国网站 | 38 | D | ✓ | ✗ | EC 256 | 199 天 |  |
| www.taobao.com | 中国网站 | 38 | D | ✓ | ✗ | EC 256 | 198 天 | Alibaba Cloud |
| www.tmall.com | 中国网站 | 38 | D | ✓ | ✗ | EC 256 | 198 天 | Alibaba Cloud |
| yandex.ru | 全球热门 | 38 | D | ✓ | ✗ | EC 256 | 199 天 |  |
| cloud.tencent.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 187 天 | Tencent Cloud |
| ecfr.gov | 美国政府 | 33 | D | ✓ | ✗ | RSA 2048 | 198 天 |  |
| federalregister.gov | 美国政府 | 33 | D | ✓ | ✗ | RSA 2048 | 198 天 |  |
| gwu.edu | 大学 | 33 | D | ✓ | ✗ | RSA 2048 | 197 天 |  |
| illinois.edu | 大学 | 33 | D | ✓ | ✗ | RSA 2048 | 197 天 |  |
| iu.edu | 大学 | 33 | D | ✓ | ✗ | RSA 2048 | 197 天 |  |
| m365.cloud.microsoft | 全球热门 | 33 | D | ✓ | ✗ | RSA 2048 | 198 天 | Azure |
| outlook.live.com | 全球热门 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Azure |
| temu.com → www.temu.com | 全球热门 | 33 | D | ✓ | ✗ | RSA 2048 | 198 天 |  |
| uab.edu → www.uab.edu | 大学 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 |  |
| usf.edu → www.usf.edu | 大学 | 33 | D | ✓ | ✗ | RSA 2048 | 197 天 | Azure |
| virginia.edu → www.virginia.edu | 大学 | 33 | D | ✓ | ✗ | RSA 2048 | 197 天 |  |
| vk.ru | 全球热门 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 |  |
| www.163.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Alibaba Cloud |
| www.alipay.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Alibaba Cloud |
| www.beijing.gov.cn | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Knownsec |
| www.cctv.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Wangsu |
| www.douyin.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Alibaba Cloud |
| www.gov.cn | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 198 天 | Baishan Cloud |
| www.jd.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 197 天 | Wangsu |
| www.mfa.gov.cn | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Wangsu |
| www.mi.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Wangsu |
| www.pbc.gov.cn | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Wangsu |
| www.people.com.cn | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Wangsu |
| www.pinduoduo.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 |  |
| www.qq.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Tencent Cloud |
| www.zhihu.com | 中国网站 | 33 | D | ✓ | ✗ | RSA 2048 | 199 天 | Tencent Cloud |
| yahoo.co.jp → www.yahoo.co.jp | 全球热门 | 33 | D | ✓ | ✗ | RSA 2048 | 198 天 |  |
| www.netflix.com | 全球热门 | 30 | D | ✓ | ✗ | EC 256 | 365 天 |  |
| colorado.edu → www.colorado.edu | 大学 | 25 | D | ✗ | ✗ | RSA 2048 | 30 天 | Fastly |
| home.dartmouth.edu | 大学 | 25 | D | ✗ | ✗ | EC 256 | 90 天 | Cloudflare |
| pitt.edu → www.pitt.edu | 大学 | 25 | D | ✗ | ✗ | RSA 2048 | 30 天 | Fastly |
| southstatebank.com → www.southstatebank.com | 金融 | 25 | D | ✗ | ✗ | EC 256 | 90 天 | Cloudflare |
| tufts.edu → www.tufts.edu | 大学 | 25 | D | ✗ | ✗ | RSA 2048 | 30 天 | Fastly |
| ufl.edu → www.ufl.edu | 大学 | 25 | D | ✓ | ✗ | RSA 2048 | 397 天 |  |
| www.58.com | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 397 天 |  |
| www.fudan.edu.cn | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 397 天 |  |
| www.icbc.com.cn | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 365 天 | Wangsu |
| www.sina.com.cn | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 395 天 | Alibaba Cloud |
| www.thepaper.cn | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 397 天 | Baidu |
| www.xiaohongshu.com | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 395 天 | Tencent Cloud |
| www.yale.edu | 大学 | 25 | D | ✗ | ✗ | RSA 2048 | 30 天 | Fastly |
| www.zju.edu.cn | 中国网站 | 25 | D | ✓ | ✗ | RSA 2048 | 393 天 | Alibaba Cloud |
| mail.ru | 全球热门 | 20 | D | ✗ | ✗ | RSA 2048 | 90 天 |  |
| aliexpress.com | 全球热门 | 18 | D | ✗ | ✗ | EC 256 | 198 天 |  |
| weibo.com | 中国网站 | 18 | D | ✗ | ✗ | EC 256 | 199 天 |  |
| brandeis.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 198 天 | AWS |
| globo.com → www.globo.com | 全球热门 | 13 | D | ✗ | ✗ | RSA 2048 | 189 天 |  |
| gsaadvantage.gov | 美国政府 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 |  |
| morganstanley.com → www.morganstanley.com | 金融 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Akamai |
| northwestern.edu → www.northwestern.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 197 天 |  |
| opm.gov → www.opm.gov | 美国政府 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Akamai |
| rochester.edu → www.rochester.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 |  |
| uci.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 198 天 |  |
| ucsd.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 198 天 |  |
| usajobs.gov → www.usajobs.gov | 美国政府 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Akamai |
| utah.edu → www.utah.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 |  |
| www.12306.cn | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 198 天 | Wangsu |
| www.1688.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Alibaba Cloud |
| www.baidu.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Baidu |
| www.boc.cn | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 |  |
| www.ccb.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 |  |
| www.citi.com | 金融 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Akamai |
| www.cmbchina.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 |  |
| www.huawei.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 191 天 | Akamai |
| www.kuaishou.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 184 天 |  |
| www.meituan.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Tencent Cloud |
| www.mit.edu | 大学 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Akamai |
| www.news.cn | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Baishan Cloud |
| www.shanghai.gov.cn | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 198 天 |  |
| www.sohu.com | 中国网站 | 13 | D | ✗ | ✗ | RSA 2048 | 199 天 | Tencent Cloud |
| www.pku.edu.cn | 中国网站 | 10 | D | ✗ | ✗ | RSA 3072 | 393 天 |  |
| www.rutgers.edu | 大学 | 10 | D | ✗ | ✗ | RSA 4096 | 366 天 |  |
| www.youku.com | 中国网站 | 10 | D | ✗ | ✗ | EC 256 | 397 天 | Alibaba Cloud |
| cmu.edu → www.cmu.edu | 大学 | 5 | D | ✗ | ✗ | RSA 2048 | 397 天 | Fastly |
| va.gov → www.va.gov | 美国政府 | 5 | D | ✗ | ✗ | RSA 2048 | 395 天 |  |
| www.ifeng.com | 中国网站 | 5 | D | ✗ | ✗ | RSA 2048 | 396 天 | Tencent Cloud |
| www.mgtv.com | 中国网站 | 5 | D | ✗ | ✗ | RSA 2048 | 365 天 | Tencent Cloud |

## 说明

- 清单里的主机名如果在 X 和 www.X 之间跳转（比如根域名跳到 www），测的是跳转后的那个；跳去别的主机名不跟。
- 网站放在 CDN 后面时，测到的是 CDN 节点的配置，不一定是网站自己的服务器。
- 结果只代表扫描那一刻、从扫描所在的网络看到的情况。很多网站会按访问者的位置分配不同的节点，换个地方测可能不一样。
- “后量子密钥交换”指能用后量子混合组（X25519MLKEM768、SecP256r1MLKEM768、SecP384r1MLKEM1024 之一）完成 TLS 1.3 握手，防的是“先存后解”。它不代表证书和握手签名也是后量子的，那要看“证书密钥”一栏。
- 评分：后量子密钥交换 50 分，TLS 1.3 20 分，证书有效期最多 20 分，证书密钥最多 10 分。A ≥ 85，B 65–84，C 40–64，D < 40。
