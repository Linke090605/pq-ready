/* “我的域名”那一页的脚本：登录、添加域名、移除域名；配置里填了检测服务的地址时，还能当场检测一个网站。
   和数据库通信用的是 Supabase 官方的浏览器库（前面的 script 标签，全局变量 supabase）。
   谁能看到、改到哪些行，由数据库的行级安全策略决定（supabase/schema.sql）；这里做的检查只是为了早点给出提示。
   检测是检测服务做的（pqready/service.py）：这里带着登录令牌把域名发过去，结果用 detail.js 显示，和公开网页一个样。
   页面上的文字一律用 textContent 放，不拼 HTML。 */
(() => {
'use strict';

const CFG = JSON.parse(document.getElementById('pq-config').textContent);
const API = CFG.api || '';  // 检测服务的地址；没配就没有“检测”这个功能
const $ = id => document.getElementById(id);
const el = PQDetail.el;
const MAX = 20;
const CHECK_TIMEOUT = 100000;  // 等检测服务多久（毫秒）。服务自己最多测一分钟，再留出它从休眠里醒过来的时间
const SLOW_AFTER = 5000;       // 等了这么久还没结果，就告诉人可能是服务在启动
// 这两条和 supabase/schema.sql 里 domains_host_format 的规则一致
const HOST = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const NOT_PUBLIC = /\.(local|localhost|localdomain|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)$/;

const TEXT = {
  zh: {
    pageTitle: '我的域名 PQ-Ready',
    tagline: '网站后量子就绪检测',
    langLabel: '语言',
    title: '我的域名',
    lede: '内测中，凭邀请使用。现在可以登录并添加域名；自动检测和邮件提醒还在做。',
    ledeCheck: '内测中，凭邀请使用。现在可以当场检测任意一个网站，也可以把自己的域名加进列表；定时检测和邮件提醒还在做。',
    loading: '正在检查登录状态…',
    broken: '页面没有加载完整，刷新一下试试。',
    signIn: '用 GitHub 登录',
    signInNote: '登录后会保存你 GitHub 账号的邮箱和你添加的域名，只用来给你显示检测结果和发提醒。',
    signInFailed: '登录没有完成，请再试一次。',
    signOut: '退出登录',
    signedInAs: email => email ? `已登录：${email}` : '已登录',
    notInvited: email => email ? `${email} 还不在内测名单里。` : '没有从 GitHub 拿到你的邮箱，没法核对内测名单。',
    askInvite: '想参加内测，把上面这个邮箱发给邀请你的人，请他加进名单，然后刷新这个页面。',
    addLabel: '添加一个域名',
    addButton: '添加',
    checkOrAddLabel: '检测或添加一个域名',
    checkButton: '检测',
    addToList: '加到列表',
    checking: host => `正在检测 ${host}…`,
    checkingSlow: host => `正在检测 ${host}… 检测服务闲着的时候会休眠，叫醒它可能要半分钟。`,
    fresh: '刚测完。',
    cachedNote: m => m < 1 ? '这是不到一分钟前测的结果。同一个网站十分钟内不重复检测。' : `这是 ${m} 分钟前测的结果。同一个网站十分钟内不重复检测。`,
    listNoteCheck: '点域名右边的“检测”可以马上测一次。定时检测上线后，结果会显示在每个域名旁边。',
    checkNote: '检测是检测服务做的：你输入的域名会发给它，它会记下哪个账号在什么时候测了哪个域名，用来排查问题和防止滥用。',
    cNotPublic: '这个域名指向的不是公网地址，不能检测。',
    cPort: '这个网站把访问者带去了 443 以外的端口，检测服务不连那些端口。',
    cRate: n => n > 90 ? `检测得太频繁了，${Math.ceil(n / 60)} 分钟后再试。` : `检测得太频繁了，${n} 秒后再试。`,
    cBusy: '检测服务正忙，过十几秒再试。',
    cTimeout: '这个网站一分钟内没测完。检测还在后台继续，过一两分钟再点一次“检测”，会直接给出结果。',
    cExpired: '登录已经过期。刷新页面，重新登录后再试。',
    cService: '检测服务出了点问题，稍后再试。',
    cUnreachable: '连不上检测服务，稍后再试。',
    listTitle: n => `已添加 ${n} / ${MAX} 个`,
    keptTitle: n => `你之前添加的 ${n} 个域名`,
    listNote: '检测功能上线后，结果会显示在每个域名旁边。',
    empty: '还没有域名。在上面输入一个，比如 example.com。',
    added: day => `${day} 添加`,
    remove: '移除',
    confirmRemove: '确认移除',
    badHost: '这不是一个能检测的域名。请输入 example.com 这样的公网域名，不能是 IP 地址。',
    duplicate: '这个域名已经在列表里了。',
    limit: `已经有 ${MAX} 个了。先移除一个再添加。`,
    denied: '没有权限：你的邮箱不在内测名单里。',
    network: '连不上服务器，稍后再试。',
    failed: '没有成功，稍后再试。',
    foot: 'PQ-Ready 是一个学生项目。内测期间服务可能中断，数据可能被清空。',
  },
  en: {
    pageTitle: 'My domains – PQ-Ready',
    tagline: 'Post-quantum readiness of websites',
    langLabel: 'Language',
    title: 'My domains',
    lede: 'Invite-only beta. You can sign in and add domains now. Automatic checks and email alerts are still being built.',
    ledeCheck: 'Invite-only beta. You can check any website on the spot and add your own domains to a list. Scheduled checks and email alerts are still being built.',
    loading: 'Checking sign-in…',
    broken: 'The page did not load completely. Try reloading it.',
    signIn: 'Sign in with GitHub',
    signInNote: 'Signing in stores your GitHub account\'s email address and the domains you add. They are used only to show you results and send you alerts.',
    signInFailed: 'Sign-in did not complete. Try again.',
    signOut: 'Sign out',
    signedInAs: email => email ? `Signed in as ${email}` : 'Signed in',
    notInvited: email => email ? `${email} is not on the beta list yet.` : 'GitHub did not provide an email address for your account, so the beta list cannot be checked.',
    askInvite: 'To join the beta, send the email address above to the person who invited you, ask them to add it, then reload this page.',
    addLabel: 'Add a domain',
    addButton: 'Add',
    checkOrAddLabel: 'Check or add a domain',
    checkButton: 'Check',
    addToList: 'Add to list',
    checking: host => `Checking ${host}…`,
    checkingSlow: host => `Checking ${host}… The check service sleeps when idle, and waking it can take half a minute.`,
    fresh: 'Measured just now.',
    cachedNote: m => m < 1 ? 'This result is less than a minute old. The same website is not measured again within ten minutes.' : `This result is ${m} ${m === 1 ? 'minute' : 'minutes'} old. The same website is not measured again within ten minutes.`,
    listNoteCheck: 'Select "Check" next to a domain to measure it now. Results will appear next to each domain once scheduled checks go live.',
    checkNote: 'Checks are done by the check service: the domain you enter is sent to it, and it logs which account checked which domain and when, to investigate problems and prevent abuse.',
    cNotPublic: 'This domain does not point to a public address, so it cannot be checked.',
    cPort: 'This website sends visitors to a port other than 443. The check service does not connect to other ports.',
    cRate: n => n > 90 ? `Too many checks. Try again in ${Math.ceil(n / 60)} minutes.` : `Too many checks. Try again in ${n} seconds.`,
    cBusy: 'The check service is busy. Try again in a few seconds.',
    cTimeout: 'This website was not finished within a minute. The check continues in the background. Select "Check" again in a minute or two to get the result.',
    cExpired: 'Your sign-in has expired. Reload the page and sign in again.',
    cService: 'The check service had a problem. Try again shortly.',
    cUnreachable: 'Could not reach the check service. Try again shortly.',
    listTitle: n => `${n} of ${MAX} added`,
    keptTitle: n => `The ${n} ${n === 1 ? 'domain' : 'domains'} you added earlier`,
    listNote: 'Results will appear next to each domain once checks go live.',
    empty: 'No domains yet. Enter one above, for example example.com.',
    added: day => `added ${day}`,
    remove: 'Remove',
    confirmRemove: 'Confirm removal',
    badHost: 'That is not a domain that can be checked. Enter a public domain such as example.com. IP addresses are not accepted.',
    duplicate: 'This domain is already in your list.',
    limit: `You already have ${MAX}. Remove one before adding another.`,
    denied: 'Not allowed: your email is not on the beta list.',
    network: 'Could not reach the server. Try again shortly.',
    failed: 'That did not work. Try again shortly.',
    foot: 'PQ-Ready is a student project. During the beta the service may be interrupted and data may be reset.',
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

const S = {
  lang: pickLang(),
  ready: false,      // 登录状态查清楚了没有
  user: null,        // 登录的人；没登录是 null
  invited: false,    // 在不在内测名单里
  domains: [],       // [{id, host, created_at}]
  busy: false,       // 正在等服务器，按钮先不能点
  status: null,      // 页面顶上的一句话：{key, bad}
  fieldMsg: null,    // 输入框下面的提示：TEXT 里的键，或者 {key, arg}（那一条文字要带一个数）
  confirming: null,  // 正在等“确认移除”的那一行的 id
  checking: null,    // 正在检测的域名；没在检测是 null
  slow: false,       // 这次检测等得有点久了
  result: null,      // 最近一次检测的结果：{data, cached, age}
};
let t = TEXT[S.lang];

// 把用户输入的东西变成一个主机名：去掉 https://、路径、端口，中文域名转成 xn-- 的写法。不是公网域名就返回 null。
function toHost(input) {
  let text = String(input).trim().toLowerCase();
  if (!text || /\s/.test(text)) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//.test(text)) text = 'https://' + text;
  let host;
  try { host = new URL(text).hostname; } catch (e) { return null; }
  host = host.replace(/\.$/, '');
  return host.length <= 253 && HOST.test(host) && !NOT_PUBLIC.test(host) ? host : null;
}

// 服务器报的错属于哪一种（返回 TEXT 里的键）
function problem(error) {
  const code = error && error.code;
  if (code === '23505') return 'duplicate';
  if (code === '23514') return 'badHost';
  if (code === 'PQ001') return 'limit';
  if (code === '42501') return 'denied';
  if (!code || /fetch|network/i.test((error && error.message) || '')) return 'network';
  return 'failed';
}

// 检测服务报的错（短代号）对应哪一条文字
const CHECK_ERRORS = {
  bad_host: 'badHost', not_public: 'cNotPublic', port: 'cPort', rate_limited: 'cRate', busy: 'cBusy', timeout: 'cTimeout',
  unauthorized: 'cExpired', not_invited: 'denied', unreachable: 'cUnreachable',
};

// ---------- 和 Supabase 通信 ----------

// 登录被取消或出错时，GitHub 会把人带回来并在地址里写上 error=…：记一句提示，再把地址清干净
const back = new URLSearchParams(location.search);
if (back.has('error') || back.has('error_description')) {
  S.status = { key: 'signInFailed', bad: true };
  history.replaceState(null, '', location.pathname);
}

let client = null;
try {
  client = window.supabase.createClient(CFG.url, CFG.key, {
    auth: { flowType: 'pkce', detectSessionInUrl: true, persistSession: true, autoRefreshToken: true },
  });
} catch (e) {
  console.error(e);
}

let turn = 0;  // 第几次加载：慢的那次回来时如果已经有更新的一次，就作废

async function load() {
  const mine = ++turn;
  const { data, error } = await client.auth.getSession();
  if (mine !== turn) return;
  const user = !error && data && data.session ? data.session.user : null;
  let invited = false, domains = [], trouble = null;
  if (user) {
    const [invite, list] = await Promise.all([
      client.rpc('is_invited'),
      client.from('domains').select('id, host, created_at').order('created_at', { ascending: true }),
    ]);
    if (mine !== turn) return;
    trouble = invite.error || list.error;
    if (trouble) console.error(trouble);
    else { invited = invite.data === true; domains = list.data || []; }
  }
  Object.assign(S, { ready: true, user, invited, domains });
  if (trouble) S.status = { key: problem(trouble) === 'network' ? 'network' : 'failed', bad: true };
  else if (user) S.status = null;
  if (!user || !invited) forgetCheck();
  else wake();
  render();
}

async function signIn() {
  Object.assign(S, { busy: true, status: null });
  render();
  const { error } = await client.auth.signInWithOAuth({ provider: 'github', options: { redirectTo: location.origin + location.pathname } });
  if (!error) return;  // 成功的话浏览器这时已经在去 GitHub 的路上了
  console.error(error);
  Object.assign(S, { busy: false, status: { key: 'signInFailed', bad: true } });
  render();
}

async function signOut() {
  S.busy = true;
  render();
  const { error } = await client.auth.signOut();
  S.busy = false;
  if (error) { console.error(error); S.status = { key: 'failed', bad: true }; }
  await load();
}

// 表单里有两个按钮：“检测”和“加到列表”。在输入框里按回车，算按了排在前面的那个
function submitted(event) {
  event.preventDefault();
  const button = event.submitter || $('check-button') || $('add-button');
  if (button.id === 'check-button') {
    const host = toHost($('host').value);
    if (!host) { S.fieldMsg = 'badHost'; render(); return; }
    check(host);
  } else {
    addDomain();
  }
}

async function addDomain() {
  const host = toHost($('host').value);
  const early = !host ? 'badHost' : S.domains.some(d => d.host === host) ? 'duplicate' : S.domains.length >= MAX ? 'limit' : null;
  if (early) { S.fieldMsg = early; render(); return; }
  Object.assign(S, { busy: true, fieldMsg: null });
  render();
  const { data, error } = await client.from('domains').insert({ host }).select('id, host, created_at').single();
  S.busy = false;
  if (error) {
    console.error(error);
    S.fieldMsg = problem(error);
  } else {
    S.domains.push(data);
    $('host').value = '';
  }
  render();
  $('host').focus();
}

let forget = 0;

function askRemove(id) {
  S.confirming = id;
  render();
  const button = document.querySelector(`[data-remove="${id}"]`);
  if (button) button.focus();
  clearTimeout(forget);
  forget = setTimeout(() => { if (S.confirming === id) { S.confirming = null; render(); } }, 6000);  // 几秒不确认就算了
}

async function removeDomain(id) {
  Object.assign(S, { busy: true, confirming: null, fieldMsg: null });
  render();
  const { error } = await client.from('domains').delete().eq('id', id);
  S.busy = false;
  if (error) { console.error(error); S.status = { key: problem(error) === 'network' ? 'network' : 'failed', bad: true }; }
  else { S.domains = S.domains.filter(d => d.id !== id); S.status = null; }
  render();
}

// ---------- 检测一个网站 ----------

let checkTurn = 0;  // 第几次检测：慢的那次回来时如果已经点了新的一次，就作废
let woken = false;

// 检测服务闲着的时候会休眠。登录的人一进来就先碰它一下，等他输完域名，服务多半已经醒了
function wake() {
  if (!API || woken) return;
  woken = true;
  fetch(API + '/healthz').catch(() => { /* 叫不醒也没关系，真检测的时候再说 */ });
}

function forgetCheck() {
  checkTurn++;
  Object.assign(S, { checking: null, slow: false, result: null });
}

// from：是列表里哪个按钮点的（选择器）。页面重画时那个按钮会换成新的，焦点会丢，测完把焦点还给它
async function check(host, from) {
  const mine = ++checkTurn;
  Object.assign(S, { checking: host, slow: false, result: null, fieldMsg: null });
  render();
  $('check-status').scrollIntoView({ block: 'nearest' });
  const slow = setTimeout(() => { if (mine === checkTurn) { S.slow = true; render(); } }, SLOW_AFTER);
  const abort = new AbortController();
  const giveUp = setTimeout(() => abort.abort(), CHECK_TIMEOUT);
  let result = null, error = null, retry = 0;
  try {
    const { data } = await client.auth.getSession();  // 令牌快过期时，这个库会先换一个新的
    const token = data && data.session && data.session.access_token;
    if (!token) {
      error = 'unauthorized';
    } else {
      const reply = await fetch(API + '/v1/check', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token },
        body: JSON.stringify({ host }),
        signal: abort.signal,
      });
      const body = await reply.json().catch(() => null);
      if (reply.ok && body && body.ok && body.result && typeof body.result.s === 'number') {
        result = { data: body.result, cached: body.cached === true, age: Number(body.age) || 0 };
      } else {
        error = (body && typeof body.error === 'string' && body.error) || 'failed';
        retry = (body && Number(body.retry_after)) || 0;
      }
    }
  } catch (e) {
    console.error(e);
    error = abort.signal.aborted ? 'timeout' : 'unreachable';
  }
  clearTimeout(slow);
  clearTimeout(giveUp);
  if (mine !== checkTurn) return;
  Object.assign(S, { checking: null, slow: false, result });
  if (error) {
    const key = CHECK_ERRORS[error] || 'cService';
    S.fieldMsg = key === 'cRate' ? { key, arg: Math.max(1, Math.round(retry)) } : key;
  }
  render();
  const back = from && document.activeElement === document.body ? document.querySelector(from) : null;
  if (back) back.focus({ preventScroll: true });
  (error ? $('add-msg') : $('result')).scrollIntoView({ block: 'nearest' });
}

// ---------- 画页面 ----------

function render() {
  t = TEXT[S.lang];
  document.documentElement.lang = S.lang === 'zh' ? 'zh-CN' : 'en';
  document.title = t.pageTitle;
  document.querySelectorAll('[data-t]').forEach(n => { n.textContent = t[n.dataset.t]; });
  $('lede').textContent = API ? t.ledeCheck : t.lede;
  $('host-label').textContent = API ? t.checkOrAddLabel : t.addLabel;
  $('add-button').textContent = API ? t.addToList : t.addButton;
  document.querySelectorAll('[data-t-aria]').forEach(n => n.setAttribute('aria-label', t[n.dataset.tAria]));
  document.querySelectorAll('[data-lang]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.lang === S.lang)));

  const status = !client ? { key: 'broken', bad: true } : !S.ready ? { key: 'loading' } : S.status;
  $('status').textContent = status ? t[status.key] : '';
  $('status').className = 'status' + (status && status.bad ? ' bad' : '');
  $('s-out').hidden = !(client && S.ready && !S.user);
  $('s-in').hidden = !(S.ready && S.user);
  for (const id of ['sign-in', 'sign-out', 'add-button']) $(id).disabled = S.busy;
  if (API) $('check-button').disabled = S.busy || !!S.checking;
  $('check-note').hidden = !API;
  renderCheck();  // 退出登录后也要画一遍：把上一个人的检测结果从页面里拿掉
  if (!S.user) return;

  const email = S.user.email || '';
  const n = S.domains.length;
  $('who').textContent = t.signedInAs(email);
  $('not-invited').hidden = S.invited;
  $('not-invited-text').textContent = t.notInvited(email);
  $('add').hidden = !S.invited;
  const msg = S.fieldMsg;
  $('add-msg').textContent = !msg ? '' : typeof msg === 'string' ? t[msg] : t[msg.key](msg.arg);
  $('list-title').hidden = !(S.invited || n);
  $('list-title').textContent = S.invited ? t.listTitle(n) : t.keptTitle(n);
  $('list-note').hidden = !(S.invited && n);
  $('list-note').textContent = API ? t.listNoteCheck : t.listNote;
  $('domains').replaceChildren(...(n ? S.domains.map(row) : S.invited ? [el('li', { class: 'empty', text: t.empty })] : []));
}

// 检测的进度和结果：一句话（正在测、刚测完、这是几分钟前的结果），下面是结果卡片
function renderCheck() {
  const status = $('check-status'), box = $('result'), r = S.result;
  const words = S.checking ? (S.slow ? t.checkingSlow : t.checking)(S.checking)
    : r ? (r.cached ? t.cachedNote(Math.floor(r.age / 60)) : t.fresh) : '';
  status.textContent = words;
  status.hidden = !words;
  box.hidden = !r;
  if (!r) { box.replaceChildren(); return; }
  const s = r.data, d = PQDetail.TEXT[S.lang];
  const meta = [d.st[s.s], s.sh ? d.measuredAt(s.sh) : ''].filter(Boolean).join(S.lang === 'zh' ? '，' : ', ');
  box.replaceChildren(
    el('div', { class: 'r-head' }, el('h2', { class: 'r-host', id: 'result-host', text: s.h }), el('p', { class: 'r-meta', text: meta })),
    el('div', { class: 'd-body' }, PQDetail.body(s, S.lang)));
}

function row(d) {
  const confirming = S.confirming === d.id;
  const button = el('button', { type: 'button', class: 'quiet', 'data-remove': d.id, text: confirming ? t.confirmRemove : t.remove });
  button.disabled = S.busy;
  button.addEventListener('click', () => (confirming ? removeDomain(d.id) : askRemove(d.id)));
  let again = null;
  if (API && S.invited && toHost(d.host) === d.host) {  // 列表里的域名本来就过了数据库的规则；再核对一遍，只把规范的写法交给检测服务
    again = el('button', { type: 'button', class: 'quiet', 'data-check': d.id, text: t.checkButton });
    again.disabled = S.busy || !!S.checking;
    again.addEventListener('click', () => check(d.host, `[data-check="${CSS.escape(String(d.id))}"]`));
  }
  return el('li', {},
    el('span', { class: 'd-name', text: d.host }),
    el('span', { class: 'd-date', text: t.added(String(d.created_at).slice(0, 10)) }),
    again, button);
}

// ---------- 接上事件 ----------

document.querySelectorAll('[data-lang]').forEach(b => b.addEventListener('click', () => {
  S.lang = b.dataset.lang;
  try { localStorage.setItem('pq-lang', S.lang); } catch (e) { /* 存不了就算了 */ }
  render();
}));
$('sign-in').addEventListener('click', signIn);
$('sign-out').addEventListener('click', signOut);
$('add').addEventListener('submit', submitted);
$('host').addEventListener('input', () => { if (S.fieldMsg) { S.fieldMsg = null; render(); } });

if (API) {
  $('check-button').hidden = false;
  $('add-button').className = 'second';  // “检测”是主要的那个按钮
} else {
  $('check-button').remove();  // 留着的话，在输入框里按回车会算成按了它
}
render();
if (client) {
  // 登录、退出、从 GitHub 回来，这个库都会通知一声；收到就重新读一遍。
  // 不能在通知的回调里直接再调这个库（会互相等住），所以用 setTimeout 放到回调之后。
  let queued = 0;
  client.auth.onAuthStateChange(event => {
    if (!['INITIAL_SESSION', 'SIGNED_IN', 'SIGNED_OUT', 'USER_UPDATED'].includes(event)) return;
    clearTimeout(queued);  // 连着来几个通知时只读一遍
    queued = setTimeout(load, 30);
  });
}
})();
