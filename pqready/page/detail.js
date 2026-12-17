/* 一个网站的检测结果怎么显示：分数、四项得分、握手和证书的细节。
   公开网页的详情对话框（page.js）和“我的域名”那一页的结果卡片（app.js）共用这一份，两边显示的才一致。
   数据是 pqready/site.py 的 site_fields() 给的那些字段。文字一律用 textContent 放，
   数据里写了什么 HTML 都只会原样显示出来。 */
window.PQDetail = (() => {
'use strict';

const TEXT = {
  zh: {
    st: ['有后量子密钥交换', '有 TLS 1.3，没有后量子', '没有 TLS 1.3', '没测成'],
    unknownPlat: '没认出来',
    classic: g => g ? `${g}（传统）` : '传统组',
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
  },
  en: {
    st: ['Post-quantum key exchange', 'TLS 1.3, no post-quantum', 'No TLS 1.3', 'Not measured'],
    unknownPlat: 'Not recognized',
    classic: g => g ? `${g} (classical)` : 'Classical group',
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
  },
};

const MAX = [50, 20, 20, 10];  // 四项各自的满分

// 建一个元素。文字只走 textContent 和文本节点。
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

const keyText = s => [s.kt, s.kb].filter(Boolean).join(' ');
const errText = (s, lang) => (lang === 'en' && s.err_en) || s.err || '';

function howText(code, t) {
  const alert = /^alert (\d+)/.exec(code || '');
  if (alert) return t.how.alert(alert[1]);
  return t.how[code] || code || t.unknown;
}

// 一个网站的检测结果，返回一组节点（放进对话框或卡片里）。s.s：0 有后量子，1 只有 TLS 1.3，2 没有 TLS 1.3，3 没测成。
function body(s, lang) {
  const t = TEXT[lang];
  const error = errText(s, lang);
  if (s.s === 3) return [el('p', { class: 'd-note', text: t.notMeasured + (error ? ' ' + error : '') })];

  const notes = [
    s.s === 0 ? s.pg : s.s === 1 ? t.pqOnly(howText(s.ph, t)) : t.st[2],
    s.s === 2 ? (s.tv ? t.homeTls(s.tv) : howText(s.th, t)) : 'TLS ' + (s.tv || '1.3'),
    s.life == null ? t.unknown : t.days(s.life),
    keyText(s) ? keyText(s) + (s.cv ? ` (${s.cv})` : '') : t.unknown,
  ];
  const values = {
    dg: s.dg && (s.dg.toUpperCase().includes('MLKEM') ? s.dg : t.classic(s.dg)), sa: s.sa, iss: s.iss, chain: s.chain,
    left: s.left == null ? '' : t.days(s.left), pn: s.pn || t.unknownPlat, srv: s.srv, via: s.via, cname: s.cname,
    rd: s.rd && s.rd + t.notFollowed, at: s.at && s.at + ' UTC',
  };
  return [
    el('p', { class: 'd-score' }, el('span', { class: 'chip g' + s.g, text: s.g }), el('b', { text: s.sc }), el('span', { text: t.outOf })),
    el('table', { class: 'checks' }, el('tbody', {}, t.checks.map((name, i) => el('tr', {},
      el('td', { text: name }), el('td', { text: notes[i] }), el('td', { text: `${s.pts[i]} / ${MAX[i]}` }))))),
    el('h3', { text: t.factsTitle }),
    el('dl', { class: 'facts' }, Object.keys(t.facts).filter(k => values[k]).map(k => [el('dt', { text: t.facts[k] }), el('dd', { text: values[k] })])),
    s.skip ? el('p', { class: 'd-note', text: t.skipNote(s.skip) }) : null,
    s.hello === 'stalled' ? el('p', { class: 'd-note', text: t.stalledNote }) : null,
    error ? el('p', { class: 'd-note', text: t.partial + error }) : null,
  ].filter(Boolean);
}

return { TEXT, el, body };
})();
