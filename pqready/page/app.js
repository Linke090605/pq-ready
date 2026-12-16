/* “我的域名”那一页的脚本：登录、添加域名、移除域名。
   和数据库通信用的是 Supabase 官方的浏览器库（上一个 script 标签，全局变量 supabase）。
   谁能看到、改到哪些行，由数据库的行级安全策略决定（supabase/schema.sql）；这里做的检查只是为了早点给出提示。
   页面上的文字一律用 textContent 放，不拼 HTML。 */
(() => {
'use strict';

const CFG = JSON.parse(document.getElementById('pq-config').textContent);
const $ = id => document.getElementById(id);
const MAX = 20;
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
  fieldMsg: null,    // 输入框下面的提示（TEXT 里的键）
  confirming: null,  // 正在等“确认移除”的那一行的 id
};
let t = TEXT[S.lang];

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

async function addDomain(event) {
  event.preventDefault();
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

// ---------- 画页面 ----------

function render() {
  t = TEXT[S.lang];
  document.documentElement.lang = S.lang === 'zh' ? 'zh-CN' : 'en';
  document.title = t.pageTitle;
  document.querySelectorAll('[data-t]').forEach(n => { n.textContent = t[n.dataset.t]; });
  document.querySelectorAll('[data-t-aria]').forEach(n => n.setAttribute('aria-label', t[n.dataset.tAria]));
  document.querySelectorAll('[data-lang]').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.lang === S.lang)));

  const status = !client ? { key: 'broken', bad: true } : !S.ready ? { key: 'loading' } : S.status;
  $('status').textContent = status ? t[status.key] : '';
  $('status').className = 'status' + (status && status.bad ? ' bad' : '');
  $('s-out').hidden = !(client && S.ready && !S.user);
  $('s-in').hidden = !(S.ready && S.user);
  for (const id of ['sign-in', 'sign-out', 'add-button']) $(id).disabled = S.busy;
  if (!S.user) return;

  const email = S.user.email || '';
  const n = S.domains.length;
  $('who').textContent = t.signedInAs(email);
  $('not-invited').hidden = S.invited;
  $('not-invited-text').textContent = t.notInvited(email);
  $('add').hidden = !S.invited;
  $('add-msg').textContent = S.fieldMsg ? t[S.fieldMsg] : '';
  $('list-title').hidden = !(S.invited || n);
  $('list-title').textContent = S.invited ? t.listTitle(n) : t.keptTitle(n);
  $('list-note').hidden = !(S.invited && n);
  $('list-note').textContent = t.listNote;
  $('domains').replaceChildren(...(n ? S.domains.map(row) : S.invited ? [el('li', { class: 'empty', text: t.empty })] : []));
}

function row(d) {
  const confirming = S.confirming === d.id;
  const button = el('button', { type: 'button', class: 'quiet', 'data-remove': d.id, text: confirming ? t.confirmRemove : t.remove });
  button.disabled = S.busy;
  button.addEventListener('click', () => (confirming ? removeDomain(d.id) : askRemove(d.id)));
  return el('li', {},
    el('span', { class: 'd-name', text: d.host }),
    el('span', { class: 'd-date', text: t.added(String(d.created_at).slice(0, 10)) }),
    button);
}

// ---------- 接上事件 ----------

document.querySelectorAll('[data-lang]').forEach(b => b.addEventListener('click', () => {
  S.lang = b.dataset.lang;
  try { localStorage.setItem('pq-lang', S.lang); } catch (e) { /* 存不了就算了 */ }
  render();
}));
$('sign-in').addEventListener('click', signIn);
$('sign-out').addEventListener('click', signOut);
$('add').addEventListener('submit', addDomain);
$('host').addEventListener('input', () => { if (S.fieldMsg) { S.fieldMsg = null; render(); } });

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
