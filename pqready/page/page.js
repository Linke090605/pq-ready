/* PQ-Ready 公开网页的脚本。
   数据在上面那个 application/json 的标签里，由 pqready/site.py 填好；这里只管显示。
   数据里的字符串有的来自被扫描的服务器，所以一律用 textContent（下面的 el 函数）放进页面，不拼 HTML。 */
(() => {
'use strict';

const D = JSON.parse(document.getElementById('pq-data').textContent);
const $ = id => document.getElementById(id);
const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
const sites = D.sites || [];

// ---------- 两种语言的文字 ----------

const TEXT = {
  zh: {
    title: 'PQ-Ready 网站后量子就绪检测',
    desc: '每周检测一批知名网站有没有换上后量子密钥交换。',
    tagline: '网站后量子就绪检测',
    langLabel: '语言',
    appLink: '我的域名（内测）',
    h1: (n, pq) => `${n} 个知名网站里，${pq} 个已经用上后量子密钥交换。`,
    rest: (rest, a, b) => `剩下 ${rest} 个里，${a} 个有 TLS 1.3 但还没换，${b} 个连 TLS 1.3 都没有。`,
    failed: k => `另有 ${k} 个这次没测成。`,
    lede: '攻击者可以今天把加密流量录下来，等有了量子计算机再解开。网站把密钥交换换成后量子混合算法，今天录下的流量将来也解不开。',
    emptyTitle: '还没有扫描结果。',
    emptySub: '第一次扫描完成后，这里会显示结果。',
    groupLabel: '分组方式', byCat: '按类别', byPlat: '按平台',
    st: ['有后量子密钥交换', '有 TLS 1.3，没有后量子', '没有 TLS 1.3', '没测成'],
    latNote: {
      cat: '一个点是一个网站，点一下看它的检测结果。',
      plat: '一个点是一个网站。网站放在 CDN 后面时，和访问者握手的是 CDN，所以支不支持主要看平台。',
    },
    grpAria: (name, pq, n) => `${name}：${n} 个网站里 ${pq} 个有后量子密钥交换。在下面的表格里看这一组`,
    otherPlat: '其他平台', unknownPlat: '没认出来',
    tbScanned: '扫描日期（UTC）', tbSample: '样本', tbUpdate: '更新', tbCode: '代码和数据（GitHub）',
    sample: (n, k) => `${n} 个网站，${k} 类`,
    updAuto: '每周一自动重新扫描', updManual: '手动扫描',

    changesTitle: '和上一次扫描相比',
    changesSub: (prev, k) => k ? `上一次是 ${prev}，有 ${k} 处变化。` : `上一次是 ${prev}，没有网站的结果变了。`,
    moreChanges: k => `还有 ${k} 处，这里没列出来。`,
    ev: {
      added: ' 新加入样本', removed: ' 不在样本里了',
      measured: b => b ? ' 这次测出了结果' : ' 这次没测成',
      pq: b => b ? ' 开始支持后量子密钥交换' : ' 不再支持后量子密钥交换',
      t13: b => b ? ' 开始支持 TLS 1.3' : ' 不再支持 TLS 1.3',
      grade: (a, b) => ` 的等级从 ${a} 变成 ${b}`,
      plat: (a, b) => `（平台从 ${a} 换成 ${b}）`,
    },

    trendTitle: '趋势',
    trendSub: '每次扫描里，支持的网站占多大比例。',
    sPq: '后量子密钥交换', sT13: 'TLS 1.3',
    tipSites: n => `${n} 个网站`,
    showNumbers: '看数字',
    hTrend: ['扫描日期', '测出结果的网站', 'TLS 1.3', '后量子密钥交换', '平均分'],

    sitesTitle: n => `全部 ${n} 个网站`,
    sitesSub: '点一个网站，看它的握手和证书细节。',
    gradesAria: g => `等级分布：A ${g.A} 个，B ${g.B} 个，C ${g.C} 个，D ${g.D} 个`,
    gradeRange: { A: '85 分以上', B: '65–84 分', C: '40–64 分', D: '40 分以下' },
    gradeTip: (k, n, pct) => `等级 ${k}：${n} 个网站，${pct}%`,
    gradeCount: n => `（${n} 个）`,
    search: '搜索域名', fCat: '类别', fPlat: '平台', fSt: '状态',
    allCats: '全部类别', allPlats: '全部平台', allStates: '全部状态',
    showing: (k, n) => k === n ? `共 ${n} 个` : `显示 ${k} / ${n} 个`,
    noMatch: '没有符合条件的网站。', clear: '清除筛选',
    showAll: n => `显示全部 ${n} 个`,
    cols: { h: '网站', c: '类别', p: '平台', s: '密钥交换', tv: 'TLS', life: '证书', sc: '分数' },
    classic: g => g ? `${g}（传统）` : '传统组',
    cert: (key, life) => life == null ? key : `${key}，${life} 天`,

    methodTitle: '怎么测的',
    steps: [
      '访问首页，记下落在哪个主机、连的是哪个地址、响应里有没有 CDN 的痕迹。',
      '对同一个地址做三次 TLS 1.3 握手：像浏览器那样两种密钥都带、只带后量子混合组、只带传统组。',
      '读证书：公钥的类型和长度、有效期、签发者。',
      '按四项打分，满分 100。',
    ],
    scoreTitle: '打分规则',
    scoring: [
      ['后量子密钥交换', '50'],
      ['TLS 1.3', '20'],
      ['证书有效期：47 天以内 20 分，100 天以内 15 分，200 天以内 8 分', '最多 20'],
      ['证书密钥：EC 256 位以上或 RSA 3072 位以上 10 分，RSA 2048 位 5 分', '最多 10'],
    ],
    gradeRule: '等级：A 是 85 分以上，B 是 65–84，C 是 40–64，D 是 40 以下。',
    limitsTitle: '读这些结果时要知道的',
    limits: c => [
      '每个网站只从一个地点测一次。很多网站按访问者的位置把人分到不同的服务器，换个地方测，结果可能不一样。',
      '网站放在 CDN 后面时，测到的是 CDN 的节点，不一定是网站自己的服务器。',
      '“后量子密钥交换”指 TLS 1.3 握手能用后量子混合组（比如 X25519MLKEM768）完成。它防的是“先存后解”，管不到签名。'
        + (c.sig_known && !c.pq_sig ? '这次扫描里没有一个网站用后量子算法给握手签名。' : ''),
      '首页在 X 和 www.X 之间跳转时，测的是最后落到的那个；跳到别的域名不跟。',
      '平台是按 DNS 最终指向的名字和响应头认的，有认不出来的，也可能认错。',
    ],
    moreLead: '代码、扫描数据和完整报告都在 ', moreTail: '。',
    foot: g => `结果只代表扫描那一刻、从一个测量点看到的情况。页面生成于 ${g} UTC。`,

    close: '关闭',
    measuredAt: h => `测的是 ${h}`,
    outOf: ' / 100 分',
    checks: ['后量子密钥交换', 'TLS 1.3', '证书有效期', '证书密钥'],
    days: d => `${d} 天`,
    unknown: '没读到',
    pqOnly: how => `只带后量子组时，${how}`,
    homeTls: v => `首页用的是 TLS ${v}`,
    how: { ok: '握手成功', alert: n => `服务器回了 TLS alert ${n}`, closed: '服务器直接断开了连接', reset: '连接被重置', timeout: '等不到回应' },
    factsTitle: '握手和证书',
    facts: {
      dg: '像浏览器那样握手时选的组', sa: '握手签名算法', iss: '证书签发者', chain: '证书链上的密钥', left: '扫描那天证书还剩',
      pn: '平台', srv: 'Server 响应头', via: 'Via 响应头', cname: 'DNS 最终指向', rd: '首页跳转到', at: '扫描时间',
    },
    notFollowed: '（没有跟过去）',
    skipNote: k => `这个域名有 ${k} 个地址接了连接却没回应握手，测的是后面握得上手的那个地址。`,
    stalledNote: '带后量子密钥的 ClientHello 它不回应，只带传统组的才回应。',
    partial: '有一步没测出来：',
    notMeasured: '这次没测成。',
    histTitle: '变化记录',
  },
  en: {
    title: 'PQ-Ready: post-quantum readiness of websites',
    desc: 'A weekly check of whether well-known websites have switched to post-quantum key exchange.',
    tagline: 'Post-quantum readiness of websites',
    langLabel: 'Language',
    appLink: 'My domains (beta)',
    h1: (n, pq) => `${pq} of ${n} well-known websites already use post-quantum key exchange.`,
    rest: (rest, a, b) => `Of the other ${rest}, ${a} have TLS 1.3 but have not switched, and ${b} do not offer TLS 1.3 at all.`,
    failed: k => `${k} more could not be measured this time.`,
    lede: 'An attacker can record encrypted traffic today and decrypt it once a large quantum computer exists. A site that switches its key exchange to a post-quantum hybrid keeps today\'s traffic safe from that.',
    emptyTitle: 'No scan results yet.',
    emptySub: 'Results will appear here after the first scan finishes.',
    groupLabel: 'Group by', byCat: 'Category', byPlat: 'Platform',
    st: ['Post-quantum key exchange', 'TLS 1.3, no post-quantum', 'No TLS 1.3', 'Not measured'],
    latNote: {
      cat: 'One dot is one website. Select a dot to see its result.',
      plat: 'One dot is one website. When a site sits behind a CDN, the CDN does the handshake, so support mostly follows the platform.',
    },
    grpAria: (name, pq, n) => `${name}: ${pq} of ${n} websites have post-quantum key exchange. Show this group in the table below`,
    otherPlat: 'Other platforms', unknownPlat: 'Not recognized',
    tbScanned: 'Scan date (UTC)', tbSample: 'Sample', tbUpdate: 'Updates', tbCode: 'Code and data (GitHub)',
    sample: (n, k) => `${n} websites in ${k} categories`,
    updAuto: 'Rescanned automatically every Monday', updManual: 'Scanned by hand',

    changesTitle: 'Since the previous scan',
    changesSub: (prev, k) => k ? `The previous scan was on ${prev}. ${k} ${k === 1 ? 'thing' : 'things'} changed.` : `The previous scan was on ${prev}. No website changed.`,
    moreChanges: k => `${k} more not listed here.`,
    ev: {
      added: ' was added to the sample', removed: ' is no longer in the sample',
      measured: b => b ? ' was measured this time' : ' could not be measured this time',
      pq: b => b ? ' now supports post-quantum key exchange' : ' no longer supports post-quantum key exchange',
      t13: b => b ? ' now supports TLS 1.3' : ' no longer supports TLS 1.3',
      grade: (a, b) => ` moved from grade ${a} to ${b}`,
      plat: (a, b) => ` (platform changed from ${a} to ${b})`,
    },

    trendTitle: 'Trend',
    trendSub: 'Share of websites in each scan.',
    sPq: 'Post-quantum key exchange', sT13: 'TLS 1.3',
    tipSites: n => `${n} websites`,
    showNumbers: 'Show the numbers',
    hTrend: ['Scan date', 'Websites measured', 'TLS 1.3', 'Post-quantum key exchange', 'Average score'],

    sitesTitle: n => `All ${n} websites`,
    sitesSub: 'Select a website to see its handshake and certificate details.',
    gradesAria: g => `Grades: ${g.A} A, ${g.B} B, ${g.C} C, ${g.D} D`,
    gradeRange: { A: '85 or more', B: '65–84', C: '40–64', D: 'under 40' },
    gradeTip: (k, n, pct) => `Grade ${k}: ${n} websites, ${pct}%`,
    gradeCount: n => ` (${n})`,
    search: 'Search by domain', fCat: 'Category', fPlat: 'Platform', fSt: 'Status',
    allCats: 'All categories', allPlats: 'All platforms', allStates: 'All statuses',
    showing: (k, n) => k === n ? `${n} websites` : `Showing ${k} of ${n}`,
    noMatch: 'No website matches these filters.', clear: 'Clear filters',
    showAll: n => `Show all ${n}`,
    cols: { h: 'Website', c: 'Category', p: 'Platform', s: 'Key exchange', tv: 'TLS', life: 'Certificate', sc: 'Score' },
    classic: g => g ? `${g} (classical)` : 'Classical group',
    cert: (key, life) => life == null ? key : `${key}, ${life} days`,

    methodTitle: 'How it is measured',
    steps: [
      'Visit the home page and note which host it lands on, which address answered, and any CDN marks in the response.',
      'Run three TLS 1.3 handshakes against that address: one that offers both kinds of key like a browser, one with only post-quantum hybrid groups, one with only classical groups.',
      'Read the certificate: key type and size, lifetime, issuer.',
      'Score four checks, 100 points in total.',
    ],
    scoreTitle: 'Scoring',
    scoring: [
      ['Post-quantum key exchange', '50'],
      ['TLS 1.3', '20'],
      ['Certificate lifetime: 20 points up to 47 days, 15 up to 100 days, 8 up to 200 days', 'up to 20'],
      ['Certificate key: 10 points for EC of 256 bits or more or RSA of 3072 bits or more, 5 for RSA 2048', 'up to 10'],
    ],
    gradeRule: 'Grades: A is 85 or more, B is 65–84, C is 40–64, D is under 40.',
    limitsTitle: 'What to keep in mind',
    limits: c => [
      'Each website is measured once, from one place. Many sites send visitors to different servers by location, so a scan from elsewhere can differ.',
      'For a site behind a CDN, the result describes the CDN node, not necessarily the site\'s own servers.',
      '"Post-quantum key exchange" means a TLS 1.3 handshake completes with a post-quantum hybrid group such as X25519MLKEM768. It protects against "harvest now, decrypt later" and says nothing about signatures.'
        + (c.sig_known && !c.pq_sig ? ' No website in this scan signs its handshake with a post-quantum algorithm.' : ''),
      'When a home page redirects between X and www.X, the host it lands on is measured. Redirects to any other domain are not followed.',
      'Platforms are recognized from the name DNS finally points to and from response headers. Some are missed and some may be wrong.',
    ],
    moreLead: 'The code, the scan data and the full reports are on ', moreTail: '.',
    foot: g => `A result describes one moment, seen from one measurement point. Page generated ${g} UTC.`,

    close: 'Close',
    measuredAt: h => `Measured at ${h}`,
    outOf: ' / 100',
    checks: ['Post-quantum key exchange', 'TLS 1.3', 'Certificate lifetime', 'Certificate key'],
    days: d => `${d} ${d === 1 ? 'day' : 'days'}`,
    unknown: 'not read',
    pqOnly: how => `With only post-quantum groups: ${how}`,
    homeTls: v => `The home page used TLS ${v}`,
    how: { ok: 'handshake succeeded', alert: n => `the server sent TLS alert ${n}`, closed: 'the server closed the connection', reset: 'connection reset', timeout: 'no answer' },
    factsTitle: 'Handshake and certificate',
    facts: {
      dg: 'Group in a browser-like handshake', sa: 'Handshake signature algorithm', iss: 'Certificate issuer', chain: 'Certificate chain keys', left: 'Time left on scan day',
      pn: 'Platform', srv: 'Server header', via: 'Via header', cname: 'DNS finally points to', rd: 'Home page redirects to', at: 'Scanned at',
    },
    notFollowed: ' (not followed)',
    skipNote: k => `${k} ${k === 1 ? 'address of this domain' : 'addresses of this domain'} accepted the connection but did not answer the handshake. The result is from a later address that did.`,
    stalledNote: 'It does not answer a ClientHello that carries a post-quantum key, only one with classical groups.',
    partial: 'One step could not be measured: ',
    notMeasured: 'Not measured this time.',
    histTitle: 'Changes',
  },
};

// ---------- 状态 ----------

function pickLang() {
  let lang = new URLSearchParams(location.search).get('lang');
  if (lang !== 'zh' && lang !== 'en') {
    try { lang = localStorage.getItem('pq-lang'); } catch (e) { lang = null; }
  }
  if (lang !== 'zh' && lang !== 'en') lang = /^zh\b/i.test(navigator.language || '') ? 'zh' : 'en';
  return lang;
}

const FIRST = 30;  // 表格先显示这么多行，其余的点“显示全部”才出来
const S = { lang: pickLang(), group: 'cat', q: '', cat: '', plat: '', st: '', sort: 'sc', dir: -1, all: false };
let t = TEXT[S.lang];

// ---------- 小工具 ----------

// 建一个元素。文字只走 textContent 和文本节点，数据里写了什么 HTML 都只会原样显示出来。
function el(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') node.className = v;
    else if (k === 'text') node.textContent = v;
    else node.setAttribute(k, v === true ? '' : v);
  }
  node.append(...kids.flat(Infinity).filter(kid => kid != null && kid !== false));
  return node;
}

function svg(tag, attrs, ...kids) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'text') node.textContent = v; else if (v != null) node.setAttribute(k, v);
  }
  node.append(...kids.flat(Infinity).filter(Boolean));
  return node;
}

const pct = (k, n) => n ? Math.round(100 * k / n) : 0;
const catName = s => (D.categories[s.c] || {})[S.lang] || '';
const groupName = g => g.id === '_other' ? t.otherPlat : g.id === '_unknown' ? t.unknownPlat : g.id;
const platName = s => s.pn || t.unknownPlat;
const errText = s => (S.lang === 'en' && s.err_en) || s.err || '';
const kexText = s => s.s === 0 ? (s.pg || t.st[0]) : s.s === 1 ? t.classic(s.dg) : t.st[s.s];
const keyText = s => [s.kt, s.kb].filter(Boolean).join(' ');
const certText = s => s.kt ? t.cert(keyText(s), s.life) : '–';

function howText(code) {
  const alert = /^alert (\d+)/.exec(code || '');
  if (alert) return t.how.alert(alert[1]);
  return t.how[code] || code || t.unknown;
}

// ---------- 悬停提示 ----------

const tip = $('tip');

function showTip(nodes, e) {
  tip.replaceChildren(...nodes);
  tip.hidden = false;
  moveTip(e);
}

function moveTip(e) {
  if (tip.hidden) return;
  const box = tip.getBoundingClientRect();
  let x = e.clientX + 14, y = e.clientY + 18;
  if (x + box.width > innerWidth - 8) x = e.clientX - box.width - 14;
  if (y + box.height > innerHeight - 8) y = e.clientY - box.height - 14;
  tip.style.left = Math.max(8, x) + 'px';
  tip.style.top = Math.max(8, y) + 'px';
}

function hideTip() { tip.hidden = true; }

function siteTip(s) {
  return [
    el('strong', { text: s.h }),
    el('span', { class: 'tip-row' }, el('span', { class: 'mark s' + s.s }), el('span', { text: kexText(s) })),
    el('span', { class: 'muted', text: [catName(s), platName(s), s.g ? `${s.g} ${s.sc}` : ''].filter(Boolean).join(S.lang === 'zh' ? '，' : ', ') }),
  ];
}

// ---------- 页头：结论、点阵、标题栏 ----------

function renderStatic() {
  document.documentElement.lang = S.lang === 'zh' ? 'zh-CN' : 'en';
  document.title = t.title;
  document.querySelector('meta[name="description"]').setAttribute('content', t.desc);
  document.querySelectorAll('[data-t]').forEach(n => { n.textContent = t[n.dataset.t]; });
  document.querySelectorAll('[data-t-ph]').forEach(n => { n.placeholder = t[n.dataset.tPh]; });
  document.querySelectorAll('[data-t-aria]').forEach(n => n.setAttribute('aria-label', t[n.dataset.tAria]));
  document.querySelectorAll('[data-lang]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.lang === S.lang)));
  document.querySelectorAll('[data-group]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.group === S.group)));
  for (const id of ['tb-repo', 'repo-link']) $(id).href = D.repo;
  $('tb-repo').textContent = D.repo.replace('https://github.com/', '');
  $('repo-link').textContent = 'GitHub';
  $('foot').textContent = t.foot(D.generated);
  if (D.app) { $('app-link').href = D.app; $('app-link').hidden = false; }  // 有“我的域名”那一页时才显示入口
}

function renderHero() {
  if (!D.scan) {
    $('finding').textContent = t.emptyTitle;
    $('finding-rest').textContent = t.emptySub;
    for (const id of ['lede', 'census', 'main']) $(id).hidden = true;
    return;
  }
  const c = D.counts, n = D.scan.n, rest = n - c.pq;
  $('finding').textContent = t.h1(n, c.pq);
  const lines = [rest > 0 ? t.rest(rest, c.t13only, c.none) : '', D.scan.failed ? t.failed(D.scan.failed) : ''].filter(Boolean);
  $('finding-rest').textContent = lines.join(S.lang === 'zh' ? '' : ' ');
  $('finding-rest').hidden = !lines.length;
  $('tb-scanned').textContent = D.scan.date;
  $('tb-sample').textContent = t.sample(D.scan.total, D.categories.length);
  $('tb-update').textContent = D.automated ? t.updAuto : t.updManual;
  const shown = [0, 1, 2].concat(D.scan.failed ? [3] : []);
  $('legend').replaceChildren(...shown.map(i => el('li', {}, el('span', { class: 'mark s' + i }), t.st[i])));
}

// 点只建一次，换分组时把同一批点挪到新位置，这样才能做出“飞过去”的动画
const order = sites.map((_, i) => i).sort((a, b) => sites[a].s - sites[b].s || sites[a].h.localeCompare(sites[b].h));
const dots = sites.map((s, i) => { const d = el('span', { class: 'dot s' + s.s }); d.dataset.i = i; return d; });

function renderLattice(animate) {
  const byCat = S.group === 'cat';
  const before = animate && !calm ? dots.map(d => d.getBoundingClientRect()) : null;
  $('lat-note').textContent = t.latNote[S.group];
  $('lattice').replaceChildren(...(byCat ? D.categories : D.platforms).map((g, gi) => {
    const name = byCat ? g[S.lang] : groupName(g);
    const label = el('button', { type: 'button', class: 'grp-label', 'aria-label': t.grpAria(name, g.pq, g.n) },
      el('span', { class: 'grp-name', text: name }),
      el('span', { class: 'grp-frac', text: `${g.pq} / ${g.n}` }),
      el('span', { class: 'grp-pct', text: g.n ? pct(g.pq, g.n) + '%' : '–' }));
    label.addEventListener('click', () => filterByGroup(gi));
    const members = order.filter(i => sites[i][byCat ? 'c' : 'p'] === gi);
    return el('li', { class: 'grp' }, label, el('div', { class: 'dots', 'aria-hidden': 'true' }, members.map(i => dots[i])));
  }));
  if (before) fly(before);
}

// 先量好每个点原来在哪，挪完再量一次，把差值当成位移放上去，然后让位移归零
function fly(before) {
  const moved = [];
  dots.forEach((d, i) => {
    const now = d.getBoundingClientRect();
    const dx = before[i].left - now.left, dy = before[i].top - now.top;
    if (!dx && !dy) return;
    d.style.transition = 'none';
    d.style.transform = `translate(${dx}px, ${dy}px)`;
    moved.push(d);
  });
  requestAnimationFrame(() => requestAnimationFrame(() => {
    for (const d of moved) {
      d.style.transition = 'transform 0.6s cubic-bezier(0.2, 0.7, 0.2, 1)';
      d.style.transform = '';
    }
  }));
}

function filterByGroup(gi) {
  Object.assign(S, { q: '', st: '', cat: S.group === 'cat' ? String(gi) : '', plat: S.group === 'plat' ? String(gi) : '' });
  renderFilters();
  renderTable();
  $('sec-sites').scrollIntoView({ behavior: calm ? 'auto' : 'smooth', block: 'start' });
}

// ---------- 和上一次相比、趋势 ----------

function eventNodes(e) {
  const unknown = t.unknownPlat;
  let text = typeof t.ev[e.f] === 'function' ? (e.f === 'grade' ? t.ev.grade(e.a, e.b) : t.ev[e.f](e.b)) : t.ev[e.f];
  if (e.pa !== undefined) text += t.ev.plat(e.pa || unknown, e.pb || unknown);
  return [el('strong', { text: e.h }), text];
}

function renderChanges() {
  const sec = $('sec-changes');
  sec.hidden = !D.prev;
  if (!D.prev) return;
  const events = D.events.filter(e => e.d === D.scan.date);
  $('changes-sub').textContent = t.changesSub(D.prev, events.length);
  const items = events.slice(0, 30).map(e => el('li', {}, eventNodes(e)));
  if (events.length > items.length) items.push(el('li', { class: 'more-line', text: t.moreChanges(events.length - items.length) }));
  $('changes').replaceChildren(...items);
}

function renderTrend() {
  const pts = D.trend, box = $('trend');
  $('sec-trend').hidden = pts.length < 2;  // 只有一次扫描时画不出趋势，整段不显示
  if (pts.length < 2) return;
  $('trend-sub').textContent = t.trendSub;

  const W = 760, H = 270, left = 44, right = 52, top = 14, bottom = 30;
  const t0 = Date.parse(pts[0].d), t1 = Date.parse(pts[pts.length - 1].d);
  const X = p => left + (W - left - right) * (t1 === t0 ? 0.5 : (Date.parse(p.d) - t0) / (t1 - t0));
  const Y = v => top + (H - top - bottom) * (1 - v / 100);
  const series = [{ key: 'pq', cls: 't-pq', name: t.sPq }, { key: 't13', cls: 't-t13', name: t.sT13 }];
  const share = (p, key) => 100 * p[key] / p.n;
  const root = svg('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `${t.trendTitle}: ${series.map(s => `${s.name} ${pct(pts[pts.length - 1][s.key], pts[pts.length - 1].n)}%`).join(', ')}` });

  for (const v of [0, 25, 50, 75, 100]) {
    root.append(svg('line', { class: v ? 't-grid' : 't-base', x1: left, x2: W - right, y1: Y(v), y2: Y(v) }),
      svg('text', { class: 't-tick', x: left - 8, y: Y(v) + 4, 'text-anchor': 'end', text: v + '%' }));
  }
  const every = Math.ceil(pts.length / 6);
  pts.forEach((p, i) => {
    if (i % every && i !== pts.length - 1) return;
    if (i !== pts.length - 1 && pts.length - 1 - i < every * 0.6) return;  // 离最后一个太近就不标，免得叠在一起
    root.append(svg('text', { class: 't-tick', x: X(p), y: H - 8, 'text-anchor': 'middle', text: p.d.slice(5) }));
  });

  const cross = svg('line', { class: 't-cross', y1: top, y2: H - bottom, visibility: 'hidden' });
  root.append(cross);
  for (const s of series.slice().reverse()) {
    root.append(svg('path', { class: 't-line ' + s.cls, d: pts.map((p, i) => `${i ? 'L' : 'M'}${X(p).toFixed(1)} ${Y(share(p, s.key)).toFixed(1)}` ).join(' ') }));
    const marked = pts.length <= 16 ? pts : [pts[pts.length - 1]];
    for (const p of marked) root.append(svg('circle', { class: 't-dot ' + s.cls, cx: X(p), cy: Y(share(p, s.key)), r: 5 }));
  }

  // 线的末端标上最新的数；两个数挨得太近就上下错开一点
  const last = pts[pts.length - 1];
  const ends = series.map(s => ({ y: Y(share(last, s.key)), text: pct(last[s.key], last.n) + '%' })).sort((a, b) => a.y - b.y);
  if (ends[1].y - ends[0].y < 16) { const mid = (ends[0].y + ends[1].y) / 2; ends[0].y = mid - 8; ends[1].y = mid + 8; }
  for (const e of ends) root.append(svg('text', { class: 't-end', x: X(last) + 10, y: e.y + 4.5, text: e.text }));

  const hit = svg('rect', { class: 't-hit', x: left, y: top, width: W - left - right, height: H - top - bottom });
  const at = e => {
    const frame = root.getBoundingClientRect();
    const x = (e.clientX - frame.left) * W / frame.width;
    return pts.reduce((best, p) => Math.abs(X(p) - x) < Math.abs(X(best) - x) ? p : best, pts[0]);
  };
  const point = e => {
    const p = at(e);
    cross.setAttribute('x1', X(p)); cross.setAttribute('x2', X(p)); cross.setAttribute('visibility', 'visible');
    showTip([
      el('strong', { text: p.d }),
      ...series.map(s => el('span', { class: 'tip-row' }, el('span', { class: 'key ' + s.cls }), el('b', { text: pct(p[s.key], p.n) + '%' }), el('span', { class: 'muted', text: s.name }))),
      el('span', { class: 'muted', text: t.tipSites(p.n) }),
    ], e);
  };
  hit.addEventListener('pointermove', point);
  hit.addEventListener('pointerdown', point);
  hit.addEventListener('pointerleave', () => { cross.setAttribute('visibility', 'hidden'); hideTip(); });
  root.append(hit);

  const legend = el('ul', { class: 'legend trend-legend' }, series.map(s => el('li', {}, el('span', { class: 'key ' + s.cls }), s.name)));
  const rows = pts.slice().reverse().map(p => el('tr', {},
    el('td', { text: p.d }), el('td', { text: p.n }), el('td', { text: `${p.t13} (${pct(p.t13, p.n)}%)` }),
    el('td', { text: `${p.pq} (${pct(p.pq, p.n)}%)` }), el('td', { text: p.avg.toFixed(1) })));
  const table = el('details', { class: 'table-view' }, el('summary', { text: t.showNumbers }),
    el('table', { class: 'plain' }, el('thead', {}, el('tr', {}, t.hTrend.map(h => el('th', { scope: 'col', text: h })))), el('tbody', {}, rows)));
  box.replaceChildren(el('div', { class: 'trend-box' }, legend, root), table);
}

// ---------- 全部网站：等级分布、筛选、表格 ----------

function renderGrades() {
  const g = D.counts.grades, n = D.scan.n, bar = $('gbar');
  bar.setAttribute('role', 'img');
  bar.setAttribute('aria-label', t.gradesAria(g));
  const blocks = [...'ABCD'].filter(k => g[k]).map(k => {
    const block = el('div', { class: `g${k} lab` }, el('span', { text: `${k} ${g[k]}` }));
    block.style.flex = `${g[k]} 0 0px`;
    block.addEventListener('pointerenter', e => { if (e.pointerType !== 'touch') showTip([el('span', { text: t.gradeTip(k, g[k], pct(g[k], n)) })], e); });
    block.addEventListener('pointermove', moveTip);
    block.addEventListener('pointerleave', hideTip);
    return [k, block];
  });
  bar.replaceChildren(...blocks.map(([, block]) => block));
  // 字放不下的那一段不印字，个数改写到图例里（不能靠裁掉一半的字来“放下”）
  const printed = {};
  for (const [k, block] of blocks) {
    printed[k] = block.firstChild.offsetWidth + 18 <= block.clientWidth;  // 左边留 9px，右边也至少留 9px
    if (!printed[k]) { block.textContent = ''; block.classList.remove('lab'); }
  }
  $('glegend').replaceChildren(...[...'ABCD'].map(k => el('li', {}, el('span', { class: 'swatch g' + k }), `${k} ${t.gradeRange[k]}` + (printed[k] ? '' : t.gradeCount(g[k])))));
}

function renderFilters() {
  const fill = (id, first, items, value) => {
    $(id).replaceChildren(el('option', { value: '', text: first }), ...items.map(([v, text]) => el('option', { value: v, text })));
    $(id).value = value;
  };
  fill('f-cat', t.allCats, D.categories.map((c, i) => [i, c[S.lang]]), S.cat);
  fill('f-plat', t.allPlats, D.platforms.map((p, i) => [i, groupName(p)]), S.plat);
  fill('f-st', t.allStates, [0, 1, 2].concat(D.scan.failed ? [3] : []).map(i => [i, t.st[i]]), S.st);
  $('f-q').value = S.q;
}

const COLS = [
  { k: 'h' }, { k: 'c', cls: 'c-cat' }, { k: 'p', cls: 'c-plat' }, { k: 's', cls: 'c-kex' },
  { k: 'tv', cls: 'c-tls' }, { k: 'life', cls: 'c-cert' }, { k: 'sc', cls: 'num' },
];

// 每一列按什么排。null 表示这一项没有值，升序降序都排在最后。
const SORT = {
  h: s => s.h,
  c: s => catName(s),
  p: s => s.pn || null,
  s: s => s.s,
  tv: s => s.tv ? parseFloat(s.tv) : null,
  life: s => s.life == null ? null : s.life,
  sc: s => s.sc == null ? null : s.sc,
};

function sorted(list) {
  const key = SORT[S.sort];
  return list.slice().sort((a, b) => {
    const x = key(a), y = key(b);
    if ((x === null) !== (y === null)) return x === null ? 1 : -1;
    const d = x === null ? 0 : typeof x === 'string' ? x.localeCompare(y) : x - y;
    return d * S.dir || a.h.localeCompare(b.h);
  });
}

function renderHead() {
  $('thead').replaceChildren(...COLS.map(c => {
    const btn = el('button', { type: 'button', text: t.cols[c.k] });
    btn.addEventListener('click', () => {
      S.dir = S.sort === c.k ? -S.dir : (c.k === 'sc' ? -1 : 1);
      S.sort = c.k;
      renderHead();
      renderTable();
    });
    return el('th', { scope: 'col', class: c.cls, 'aria-sort': S.sort === c.k ? (S.dir > 0 ? 'ascending' : 'descending') : null }, btn);
  }));
}

function renderTable() {
  const q = S.q.trim().toLowerCase();
  const list = sorted(sites.filter(s =>
    (!q || s.h.toLowerCase().includes(q) || (s.sh || '').toLowerCase().includes(q))
    && (S.cat === '' || s.c === +S.cat) && (S.plat === '' || s.p === +S.plat) && (S.st === '' || s.s === +S.st)));
  $('tbody').replaceChildren(...list.slice(0, S.all ? list.length : FIRST).map(s => {
    const kex = cls => el('span', { class: cls }, el('span', { class: 'mark s' + s.s }), el('span', { text: kexText(s) }));
    const row = el('tr', {},
      el('td', {}, el('button', { type: 'button', class: 'host-btn', text: s.h }), kex('kex under')),  // 窄屏时密钥交换写在域名下面
      el('td', { class: 'c-cat', text: catName(s) }),
      el('td', { class: 'c-plat', text: platName(s) }),
      el('td', { class: 'c-kex' }, kex('kex')),
      el('td', { class: 'c-tls', text: s.tv || '–' }),
      el('td', { class: 'c-cert', text: certText(s) }),
      el('td', { class: 'num' }, el('span', { class: 'score' }, s.g ? el('span', { class: 'chip g' + s.g, text: s.g }) : null, el('b', { text: s.sc == null ? '–' : s.sc }))));
    row.addEventListener('click', () => openDetail(s));
    return row;
  }));
  $('count').textContent = t.showing(list.length, sites.length);
  $('none').hidden = list.length > 0;
  $('all').hidden = S.all || list.length <= FIRST;
  $('show-all').textContent = t.showAll(list.length);
}

// ---------- 一个网站的检测结果 ----------

function openDetail(s) {
  hideTip();
  const dlg = $('detail');
  const close = el('button', { type: 'button', class: 'd-close', text: t.close });
  close.addEventListener('click', () => dlg.close());
  const meta = [catName(s), platName(s), s.sh ? t.measuredAt(s.sh) : ''].filter(Boolean).join(S.lang === 'zh' ? '，' : ', ');
  const head = el('div', { class: 'd-head' }, el('div', {}, el('h2', { class: 'd-host', id: 'd-host', text: s.h }), el('p', { class: 'd-meta', text: meta })), close);
  const body = el('div', { class: 'd-body' });

  if (s.s === 3) {
    body.append(el('p', { class: 'd-note', text: t.notMeasured + (errText(s) ? ' ' + errText(s) : '') }));
  } else {
    const notes = [
      s.s === 0 ? s.pg : s.s === 1 ? t.pqOnly(howText(s.ph)) : t.st[2],
      s.s === 2 ? (s.tv ? t.homeTls(s.tv) : howText(s.th)) : 'TLS ' + (s.tv || '1.3'),
      s.life == null ? t.unknown : t.days(s.life),
      keyText(s) ? keyText(s) + (s.cv ? ` (${s.cv})` : '') : t.unknown,
    ];
    const max = [50, 20, 20, 10];
    body.append(
      el('p', { class: 'd-score' }, el('span', { class: 'chip g' + s.g, text: s.g }), el('b', { text: s.sc }), el('span', { text: t.outOf })),
      el('table', { class: 'checks' }, el('tbody', {}, t.checks.map((name, i) => el('tr', {},
        el('td', { text: name }), el('td', { text: notes[i] }), el('td', { text: `${s.pts[i]} / ${max[i]}` }))))));

    const values = {
      dg: s.dg && (s.dg.toUpperCase().includes('MLKEM') ? s.dg : t.classic(s.dg)), sa: s.sa, iss: s.iss, chain: s.chain,
      left: s.left == null ? '' : t.days(s.left), pn: platName(s), srv: s.srv, via: s.via, cname: s.cname,
      rd: s.rd && s.rd + t.notFollowed, at: s.at && s.at + ' UTC',
    };
    body.append(el('h3', { text: t.factsTitle }), el('dl', { class: 'facts' },
      Object.keys(t.facts).filter(k => values[k]).map(k => [el('dt', { text: t.facts[k] }), el('dd', { text: values[k] })])));
    if (s.skip) body.append(el('p', { class: 'd-note', text: t.skipNote(s.skip) }));
    if (s.hello === 'stalled') body.append(el('p', { class: 'd-note', text: t.stalledNote }));
    if (errText(s)) body.append(el('p', { class: 'd-note', text: t.partial + errText(s) }));
  }

  const events = (D.events || []).filter(e => e.h === s.h).reverse();
  if (events.length) {
    body.append(el('h3', { text: t.histTitle }), el('ul', { class: 'd-events' },
      events.map(e => el('li', {}, el('time', { datetime: e.d, text: e.d }), String(eventNodes(e)[1]).trim()))));
  }

  dlg.replaceChildren(head, body);
  if (!dlg.open) dlg.showModal();
  body.scrollTop = 0;
}

// ---------- 接上事件，画第一遍 ----------

function renderAll(animate) {
  t = TEXT[S.lang];
  renderStatic();
  renderHero();
  if (!D.scan) return;
  renderLattice(animate);
  renderChanges();
  renderTrend();
  $('sites-title').textContent = t.sitesTitle(sites.length);
  renderGrades();
  renderFilters();
  renderHead();
  renderTable();
  $('steps').replaceChildren(...t.steps.map(text => el('li', { text })));
  $('scoring').replaceChildren(el('tbody', {}, t.scoring.map(([name, points]) => el('tr', {}, el('td', { text: name }), el('td', { text: points })))));
  $('limits').replaceChildren(...t.limits(D.counts).map(text => el('li', { text })));
}

document.querySelectorAll('[data-lang]').forEach(b => b.addEventListener('click', () => {
  S.lang = b.dataset.lang;
  try { localStorage.setItem('pq-lang', S.lang); } catch (e) { /* 存不了就算了，下次按浏览器语言来 */ }
  renderAll(false);
}));

document.querySelectorAll('[data-group]').forEach(b => b.addEventListener('click', () => {
  if (S.group === b.dataset.group) return;
  S.group = b.dataset.group;
  document.querySelectorAll('[data-group]').forEach(x => x.setAttribute('aria-pressed', String(x === b)));
  renderLattice(true);
}));

const lattice = $('lattice');
const dotAt = e => { const d = e.target.closest && e.target.closest('.dot'); return d ? sites[d.dataset.i] : null; };
lattice.addEventListener('pointerover', e => { const s = dotAt(e); if (s && e.pointerType !== 'touch') showTip(siteTip(s), e); });
lattice.addEventListener('pointermove', moveTip);
lattice.addEventListener('pointerout', e => { if (dotAt(e)) hideTip(); });
lattice.addEventListener('click', e => { const s = dotAt(e); if (s) openDetail(s); });

$('f-q').addEventListener('input', e => { S.q = e.target.value; renderTable(); });
for (const [id, key] of [['f-cat', 'cat'], ['f-plat', 'plat'], ['f-st', 'st']]) {
  $(id).addEventListener('change', e => { S[key] = e.target.value; renderTable(); });
}
$('clear').addEventListener('click', () => {
  Object.assign(S, { q: '', cat: '', plat: '', st: '' });
  renderFilters();
  renderTable();
  $('f-q').focus();
});

$('show-all').addEventListener('click', () => { S.all = true; renderTable(); });

const dialog = $('detail');
dialog.addEventListener('click', e => { if (e.target === dialog) dialog.close(); });  // 点对话框外面的暗处也能关
window.addEventListener('scroll', hideTip, { passive: true });
let resizing = 0;
window.addEventListener('resize', () => { cancelAnimationFrame(resizing); resizing = requestAnimationFrame(() => { if (D.scan) renderGrades(); }); });

renderAll(false);
})();
