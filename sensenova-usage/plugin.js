/**
 * sensenova-usage 外部插件（纯 UI 半边）——SenseNova 多账户 Token Plan 用量看板。
 *
 * 形态：商城安装的 plugin.js，零 Node 代码、零构建（运行时直接 import），
 * 故**不使用 JSX**——一律 h(React.createElement) 助手。
 * 上游访问全部经宿主内置插件 http-gateway（/api/http-gw/*）：
 *   OAuth2+PKCE 登录链（cookie jar 在服务端 session，浏览器逐跳决策）
 *   token/密码 vault 落存（AES-GCM 密文；Bearer 经 {{vault:}} 服务端注入）
 *   401 修复链：refresh → 自动重登（密码 vault 模板注入）→ need_login。
 *
 * 凭证模型（对齐《SenseNova 用量查询集成文档》§7 的多账户扩展）：
 *   vault:snu:<账号id>.access    readable=true （前端编排 refresh 要读）
 *   vault:snu:<账号id>.refresh    readable=true （同上）
 *   vault:snu:<账号id>.password   readable=false（只能经模板注入——自动重登用）
 *   账号索引：kv-store namespace=sensenova-usage（服务端 sqlite 落盘，跨设备同步）；
 *   localStorage 仅作本机缓存（kv 不可用时的降级读），不再是权威源。
 */
const React = globalThis.__SNU_REACT__ ?? (await import('react')).default ?? (await import('react'));

/** h(tag, props, ...children)：React.createElement 的短助手 */
const h = React.createElement;

// ---------- 常量（文档 §2） ----------
const ORIGIN = 'https://platform.sensenova.cn';
const IAM = 'https://iam.sensecoreapi.cn';
const CLIENT_ID = 'nova';
const REDIRECT_URI = ORIGIN;
const SCOPE = 'openid offline offline_access';
const MAX_HOPS = 12;
const LS_ACCOUNTS = 'snu.accounts.v1';
const KV_NS = 'sensenova-usage';
const KV_KEY = 'accounts.v1';

// ---------- http-gateway 客户端 ----------
async function gw(path, body) {
  const res = await fetch(`/api/http-gw${path}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: body === undefined ? {} : { 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body ?? {}),
  });
  if (res.status === 401) throw Object.assign(new Error('未登录宿主，请先登录'), { auth: true });
  const j = await res.json().catch(() => ({ ok: false, error: `http-gateway 响应异常 HTTP ${res.status}` }));
  if (!j.ok && j.error) throw new Error(j.error);
  return j;
}
const vaultId = (accId, kind) => `snu:${accId}.${kind}`;
function vaultSet(accId, kind, value, readable) { return gw('/vault/set', { id: vaultId(accId, kind), value, readable: readable !== false }); }
function vaultGet(accId, kind) { return gw('/vault/get', { id: vaultId(accId, kind) }); }
function vaultRemoveAll(accId) {
  return Promise.all(['access', 'refresh', 'password'].map((k) =>
    gw('/vault/remove', { id: vaultId(accId, k) }).catch(() => {})));
}
const gwRequest = (opts) => gw('/request', opts);

// ---------- PKCE ----------
const b64url = (buf) => {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
/** 纯 JS SHA-256（非安全上下文 fallback：crypto.subtle 在 http:// 非 localhost 下不存在） */
function sha256Bytes(bytes) {
  const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const l = bytes.length;
  const bitLen = l * 8;
  const padded = new Uint8Array((((l + 8) >> 6) + 1) << 6);
  padded.set(bytes);
  padded[l] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(padded.length - 4, bitLen >>> 0);
  dv.setUint32(padded.length - 8, Math.floor(bitLen / 0x100000000));
  const w = new Uint32Array(64);
  const rotr = (x, n) => (x >>> n) | (x << (32 - n));
 for (let off = 0; off < padded.length; off += 64) {
   for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4);
   for (let i = 16; i < 64; i++) {
     const s0 = rotr(w[i-15],7) ^ rotr(w[i-15],18) ^ (w[i-15] >>> 3);
     const s1 = rotr(w[i-2],17) ^ rotr(w[i-2],19) ^ (w[i-2] >>> 10);
     w[i] = (w[i-16] + s0 + w[i-7] + s1) >>> 0;
   }
   let [a,b,c,d,e,f,g,h] = H;
   for (let i = 0; i < 64; i++) {
     const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
     const ch = (e & f) ^ (~e & g);
     const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
     const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
     const maj = (a & b) ^ (a & c) ^ (b & c);
     const t2 = (S0 + maj) >>> 0;
     h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
   }
   const res = [a,b,c,d,e,f,g,h];
   for (let i = 0; i <  8; i++) H[i] = (H[i] + res[i]) >>> 0;
 }
 const out = new Uint8Array(32);
 for (let i = 0; i < 8; i++) {
   out[i*4] = H[i] >>> 24; out[i*4+1] = (H[i] >>> 16) & 255;
   out[i*4+2] = (H[i] >>> 8) & 255; out[i*4+3] = H[i] &  255;
 }
 return out;
}
async function sha256Ascii(str) {
 // 优先原生（安全上下文），否则纯 JS fallback——保证 http://IP:9826 等非安全上下文可用
 if (globalThis.crypto?.subtle?.digest) {
   try {
     const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
     return b64url(digest);
   } catch { /* 落入 fallback */ }
 }
 return b64url(sha256Bytes(new TextEncoder().encode(str)));
}
async function makePkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const challenge = await sha256Ascii(verifier);
  const state = b64url(crypto.getRandomValues(new Uint8Array(16)));
  return { verifier, challenge, state };
}

/** 错误体提人话：details[].message 优先 zh（文档 §3 步骤 4） */
function humanError(errBody, fallback) {
  if (!errBody || typeof errBody !== 'object') return fallback;
  const zh = (Array.isArray(errBody.details) ? errBody.details : [])
    .find((d) => String(d?.locale ?? '').startsWith('zh'));
  return zh?.message || errBody.message || fallback;
}

// ---------- OAuth2 登录链（浏览器编排；jar 在服务端 session） ----------
function authEntryUrl(pkce) {
  return `${ORIGIN}/oauth2/auth?client_id=${CLIENT_ID}&response_type=code`
    + `&code_challenge_method=S256&code_challenge=${encodeURIComponent(pkce.challenge)}`
    + `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}&scope=${encodeURIComponent(SCOPE)}`
    + `&state=${encodeURIComponent(pkce.state)}&lang=zh-CN`;
}

/** 授权码流程公共段：从「授权入口」走到「换 token」；password 传明文或 {{vault:}} 模板 */
async function codeFlow(sessionId, username, passwordExpr) {
  const pkce = await makePkce();
  const r1 = await gwRequest({ sessionId, url: authEntryUrl(pkce) });
  const loc = r1.location ?? r1.headers?.location ?? null;
  const mc = loc ? /login_challenge=([0-9a-fA-F]+)/.exec(loc) : null;
  if (!mc) throw new Error(`授权入口未返回 login_challenge（HTTP ${r1.status}）`);
  const r2 = await gwRequest({ sessionId, url: `${IAM}/iam/authn/v1/auth/checkChallenge?challenge=${mc[1]}` });
  if (r2.json && r2.json.is_valid === false) throw new Error('登录会话已失效（challenge 无效），请重试');
  const r3 = await gwRequest({
    sessionId,
    url: `${IAM}/iam/authn/v1/auth/nova/login`,
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Referer: `${ORIGIN}/login` },
    body: JSON.stringify({ username, password: passwordExpr, challenge: mc[1], is_encrypt: false }),
  });
  const lb = r3.json ?? {};
  const redirect = lb.redirect || lb.redirect_uri || lb.redirect_to;
  if (!redirect) throw new Error(humanError(lb, '登录失败'));

  // 逐跳跟 302 取授权码（每次 gateway 调用跟一跳；≤12；state 校验）
  let url = redirect.startsWith('/') ? new URL(redirect, `${ORIGIN}/`).href : redirect;
  let code = null;
  for (let hop = 0; hop < MAX_HOPS && !code; hop++) {
    const cur = new URL(url);
    code = cur.searchParams.get('code');
    if (!code && cur.hash) {
      const fm = /code=([^&]+)/.exec(cur.hash);
      if (fm) code = decodeURIComponent(fm[1]);
    }
    if (code) {
      const back = cur.searchParams.get('state') ?? new URLSearchParams(cur.hash.slice(1)).get('state');
      if (back && back !== pkce.state) throw new Error('state 校验失败，拒绝回调');
      break;
    }
    const rr = await gwRequest({ sessionId, url });
    const next = rr.location ?? rr.headers?.location ?? null;
    if (!next) throw new Error(`重定向链第 ${hop + 1} 跳无 location（HTTP ${rr.status}）`);
    url = next.startsWith('/') ? new URL(next, cur.origin + '/').href : next;
  }
  if (!code) throw new Error(`跟随 ${MAX_HOPS} 跳仍未取到授权码`);

  const r4 = await gwRequest({
    sessionId,
    url: `${ORIGIN}/oauth2/token`,
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      client_id: CLIENT_ID,
      code,
      redirect_uri: REDIRECT_URI,
      code_verifier: pkce.verifier,
      state: pkce.state,
    }).toString(),
  });
  const tok = r4.json ?? {};
  if (!tok.access_token) throw new Error(`换 token 失败：${JSON.stringify(tok).slice(0, 160)}`);
  return { access_token: tok.access_token, refresh_token: tok.refresh_token ?? '', id_token: tok.id_token ?? '' };
}

async function loginFlow(username, password) {
  const ses = await gw('/session', {});
  return codeFlow(ses.sessionId, username, password);
}

/** 自动重登：密码经 {{vault:}} 注入 body，浏览器全程不持明文 */
async function autoRelogin(username, accId) {
  const ses = await gw('/session', {});
  return codeFlow(ses.sessionId, username, `{{vault:${vaultId(accId, 'password')}}}`);
}

async function refreshFlow(accId) {
  const r = await vaultGet(accId, 'refresh');
  if (!r.ok || !r.value) throw new Error('无 refresh_token');
  const resp = await gwRequest({
    url: `${ORIGIN}/oauth2/token`,
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'refresh_token',
      client_id: CLIENT_ID,
      refresh_token: r.value,
    }).toString(),
  });
  const tok = resp.json ?? {};
  if (!tok.access_token) throw new Error('refresh_token 已失效');
  return { access_token: tok.access_token, refresh_token: tok.refresh_token ?? r.value, id_token: tok.id_token ?? '' };
}

/** 用量查询（文档 §4）：Bearer 经 {{vault:}} 服务端注入 */
const usageFlow = (accId) => gwRequest({
  url: `${ORIGIN}/lite/console/v1/tokenplan/pool-usage`,
  headers: {
    Authorization: `Bearer {{vault:${vaultId(accId, 'access')}}}`,
    Referer: `${ORIGIN}/console`,
  },
});
const isUnauth = (resp) => resp.status === 401
  || resp.json?.code === 16
  || resp.json?.error_key === 'auth_header_missing';

// ---------- 工具 ----------
const fmt = (n) => Number(n).toLocaleString('zh-CN', { maximumFractionDigits: 2 });
/** 紧凑数字：移动端窄列用（1.2万 / 75.9万 / 1.5亿；<1万用原样千分位） */
function fmtCompact(n) {
  const v = Number(n);
  if (!Number.isFinite(v)) return '—';
  const abs = Math.abs(v);
  if (abs >= 1e8) return (v / 1e8).toFixed(abs >= 1e9 ? 0 : 1).replace(/\.0$/, '') + '亿';
  if (abs >= 1e6) return (v / 1e6).toFixed(abs >= 1e7 ? 0 : 1).replace(/\.0$/, '') + 'M';
  if (abs >= 1e4) return (v / 1e4).toFixed(abs >= 1e6 ? 0 : 1).replace(/\.0$/, '') + '万';
  return v.toLocaleString('zh-CN', { maximumFractionDigits: 2 });
}
const pctOf = (used, limit) => (Number(limit) > 0 ? Math.min(100, (Number(used) / Number(limit)) * 100) : 0);
const fillClass = (p) => (p >= 95 ? 'snu-bad' : p >= 80 ? 'snu-warn' : 'snu-ok');
function countdown(ts, tick) {
  void tick;
  const diff = Number(ts) - Math.floor(Date.now() / 1000);
  if (diff <= 0) return '即将重置';
  const hh = Math.floor(diff / 3600);
  const mm = Math.floor((diff % 3600) / 60);
  return hh > 0 ? `约 ${hh} 小时 ${mm} 分后重置` : `约 ${mm} 分后重置`;
}
const localTime = (ts) => {
  const d = new Date(Number(ts) * 1000);
  const sameDay = new Date().toDateString() === d.toDateString();
  const hm = d.toTimeString().slice(0, 5);
  return sameDay ? hm : (d.getMonth() + 1) + '/' + d.getDate() + ' ' + hm;
};
const newId = () => Array.from(crypto.getRandomValues(new Uint8Array(6)), (b) => b.toString(16).padStart(2, '0')).join('');
// ---------- 账号索引存储：kv-store 主存（跨设备），localStorage 本机缓存 ----------
const KV_URLS = {
  get: `/api/kv/get?namespace=${encodeURIComponent(KV_NS)}&key=${encodeURIComponent(KV_KEY)}`,
  set: '/api/kv/set',
  delete: '/api/kv/delete',
};
const normAccounts = (v) => (Array.isArray(v) ? v.filter((a) => a && a.id && a.username) : []);
/** 读缓存（localStorage），同步返回；null 表示无缓存 */
function readCache() {
  try { return normAccounts(JSON.parse(localStorage.getItem(LS_ACCOUNTS) ?? 'null')); }
  catch { return null; }
}
function writeCache(list) {
  try { localStorage.setItem(LS_ACCOUNTS, JSON.stringify(list)); } catch { /* 忽略 */ }
}
/** 同步初始化（首帧）：有 localStorage 缓存则先用，避免空态闪烁 */
function loadAccounts() {
  return readCache() ?? [];
}
/** 权威读：kv-store；失败/为空时回退 localStorage */
async function fetchAccountsRemote() {
  try {
    const res = await fetch(KV_URLS.get, { headers: { Accept: 'application/json' } });
    if (res.status === 401) throw Object.assign(new Error('未登录宿主，请先登录'), { auth: true });
    const j = await res.json().catch(() => null);
    const list = normAccounts(j?.value);
    if (list.length) { writeCache(list); return { list, source: 'kv' }; }
    const cached = readCache();
    if (cached?.length) return { list: cached, source: 'cache' };
    return { list: [], source: 'empty' };
  } catch (e) {
    if (e?.auth) throw e;
    // kv 不可达（如旧宿主无 kv-store 插件）：降级 localStorage
    const cached = readCache() ?? [];
    return { list: cached, source: 'cache' };
  }
}
/** 权威写：kv + 缓存同步；kv 失败不阻塞 UI（返回 false） */
async function persistAccountsRemote(list) {
  writeCache(list);
  try {
    const res = await fetch(KV_URLS.set, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ namespace: KV_NS, key: KV_KEY, value: list }),
    });
    if (res.status === 401) throw Object.assign(new Error('未登录宿主，请先登录'), { auth: true });
    const j = await res.json().catch(() => ({}));
    return !!j.ok;
  } catch (e) {
    if (e?.auth) throw e;
    return false;
  }
}
/** 删除账号后清理 kv（与 persistAccountsRemote 对称） */
async function deleteAccountsRemote() {
  try {
    const res = await fetch(KV_URLS.delete, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ namespace: KV_NS, key: KV_KEY }),
    });
    return res.ok || res.status === 401;
  } catch { return false; }
}

// ---------- 子组件（h() 形态，无 JSX） ----------
function WindowBar({ w, label, tick }) {
  const used = Number(w.used);
  const limit = Number(w.limit);
  const p = pctOf(used, limit);
  return h('div', { className: 'snu-win' },
    h('div', { className: 'snu-win-line' },
      h('span', { className: 'snu-wlab' }, label),
      h('span', { className: 'snu-wvals' }, `${fmt(used)} / ${fmt(limit)} · 剩 ${fmt(Number(w.remaining))}`)),
    h('div', { className: 'snu-bar' },
      h('div', { className: fillClass(p), style: { width: `${Math.max(2, p).toFixed(1)}%` } })),
    h('div', { className: 'snu-reset' },
      h('b', null, `${p.toFixed(1)}%`), ' 已用 · ', countdown(w.reset_at, tick), `（${localTime(w.reset_at)}）`));
}

function PoolCard({ pool, tick }) {
  const models = Array.isArray(pool.model_ids) ? pool.model_ids : [];
  const [open, setOpen] = React.useState(false);
  return h('div', { className: 'snu-pool' },
    h('div', { className: 'snu-pool-h' },
      h('span', { className: 'snu-pname' }, pool.name),
      h('span', { className: 'snu-ptype' }, pool.pool_type === 'dedicated' ? '专属池' : '默认池')),
    models.length > 0 && h('button', {
      className: open ? 'snu-models snu-models-open' : 'snu-models',
      onClick: () => setOpen((v) => !v),
    }, `模型${open ? '（点击收起）' : `（${models.length} 个，点击展开）`}：${models.join(', ')}`),
    pool.window_5h && h(WindowBar, { w: pool.window_5h, label: '5h', tick }),
    pool.window_5h && pool.window_7d && h('div', { className: 'snu-gap' }),
    pool.window_7d && h(WindowBar, { w: pool.window_7d, label: '7d', tick }));
}

function AccountCard({ acct, usage, tick, onRefresh, onRemove, onRelogin, busy }) {
  const u = usage;
  let body;
  if (busy && !u) body = h('div', { className: 'snu-soft' }, '查询中…');
  else if (!u) body = h('div', { className: 'snu-soft' }, '尚未拉取');
  else if (u.need_login) {
    body = h('div', null,
      h('div', { className: 'snu-err' }, `凭证已失效（refresh${acct.has_password ? '与自动重登' : ''}失败）`),
      h('button', { className: 'snu-btn', onClick: () => onRelogin(acct) }, '重新登录该账号'));
  } else if (u.error) body = h('div', { className: 'snu-err' }, u.error);
  else {
    const pools = Array.isArray(u.data?.pools) ? u.data.pools : [];
    const plan = u.data?.plan?.name ?? '';
    const rem5 = pools.reduce((s, p) => s + Number(p.window_5h?.remaining ?? 0), 0);
    const rem7 = pools.reduce((s, p) => s + Number(p.window_7d?.remaining ?? 0), 0);
    body = h('div', null,
      plan && h('div', { className: 'snu-userline' }, `${plan} · 5h 剩 ${fmt(rem5)} · 7d 剩 ${fmt(rem7)}`),
      pools.map((p) => h(PoolCard, { key: p.id ?? p.name, pool: p, tick })),
      pools.length === 0 && h('div', { className: 'snu-soft' }, '无积分池数据'));
  }
  const worst = u && !u.error && !u.need_login && Array.isArray(u.data?.pools)
    ? Math.max(0, ...u.data.pools.map((p) => pctOf(Number(p.window_5h?.used ?? 0), Number(p.window_5h?.limit ?? 0))))
    : 0;
  return h('div', { className: 'snu-acct' },
    h('div', { className: 'snu-acct-h1' },
      h('span', { className: 'snu-name' }, acct.label || acct.username),
      worst > 0 && h('span', { className: worst >= 95 ? 'snu-tag snu-tag-danger' : 'snu-tag' }, `${worst.toFixed(0)}% 5h`),
      h('span', { className: 'snu-acct-btns' },
        h('button', { className: 'snu-iconbtn', title: '刷新此账号', 'aria-label': '刷新此账号', onClick: () => onRefresh(acct.id) }, '⟳'),
        h('button', { className: 'snu-iconbtn', title: '删除账号（清除凭证）', 'aria-label': '删除账号', onClick: () => onRemove(acct.id) }, '✕'))),
    h('div', { className: 'snu-acct-sub' }, `${acct.username}${acct.has_password ? ' · 🔒已记住密码' : ''}`),
    body);
}

function LoginForm({ onSubmit, busy, err, prefill }) {
  const refU = React.useRef(null);
  const refP = React.useRef(null);
  const refL = React.useRef(null);
  const refR = React.useRef(null);
  React.useEffect(() => { if (refU.current && prefill) refU.current.value = prefill; }, [prefill]);
  const go = () => onSubmit({
    username: (refU.current?.value ?? '').trim(),
    password: refP.current?.value ?? '',
    label: (refL.current?.value ?? '').trim(),
    remember: !!refR.current?.checked,
  });
  return h('div', { className: 'snu-login' },
    h('div', { className: 'snu-h2' }, '添加 SenseNova 账号'),
    err && h('div', { className: 'snu-err' }, err),
    h('div', { className: 'snu-field' }, h('label', null, '账号'),
      h('input', { ref: refU, placeholder: '用户名 / 邮箱 / 手机号', autoComplete: 'off' })),
    h('div', { className: 'snu-field' }, h('label', null, '密码'),
      h('input', { ref: refP, type: 'password', placeholder: '••••••••' })),
    h('div', { className: 'snu-field' }, h('label', null, '备注名（可选）'),
      h('input', { ref: refL, placeholder: '如：主号 / 工作 / 小号' })),
    h('label', { className: 'snu-check' },
      h('input', { ref: refR, type: 'checkbox', defaultChecked: true }),
      ' 记住密码（vault 密文保管，token 失效自动重登）'),
    h('button', { className: 'snu-btn snu-primary', disabled: busy, onClick: go },
      busy ? '登录中…（OAuth2 + PKCE）' : '登录'),
    h('div', { className: 'snu-hint' }, '密码只存 http-gateway vault 密文（readable=false），只能经模板注入使用，任何接口不回传。'));
}

// ---------- 主面板 ----------
export function SenseNovaPanel() {
  const [accounts, setAccounts] = React.useState(loadAccounts);
  const [kvSource, setKvSource] = React.useState(''); // kv | cache | empty（存储来源指示）
  const [usages, setUsages] = React.useState({});
  const [showLogin, setShowLogin] = React.useState(false);
  const [loginErr, setLoginErr] = React.useState('');
  const [loginBusy, setLoginBusy] = React.useState(false);
  const [prefill, setPrefill] = React.useState('');
  const [loadingUsage, setLoadingUsage] = React.useState(false);
  const [tick, setTick] = React.useState(0);
  const [updatedAt, setUpdatedAt] = React.useState(null);
  const repairLocks = React.useRef({});

  React.useEffect(() => {
    const t = setInterval(() => setTick((x) => x + 1), 30 * 1000);
    return () => clearInterval(t);
  }, []);

  const persistAccounts = React.useCallback((list) => {
    setAccounts(list);
    void persistAccountsRemote(list).then((ok) => { if (!ok) setKvSource('cache'); });
  }, []);

  // 启动：kv 权威拉取（localStorage 缓存已先行渲染，无空态闪烁）
  React.useEffect(() => {
    let alive = true;
    fetchAccountsRemote().then((r) => {
      if (!alive) return;
      setKvSource(r.source);
      if (r.list.length) setAccounts(r.list);
    }).catch(() => { if (alive) setKvSource('cache'); });
    return () => { alive = false; };
  }, []);

  // 修复链 + 单账户查询（401 → refresh → 自动重登 → need_login）
  const fetchOne = React.useCallback(async (acc) => {
    const setResult = (patch) => setUsages((prev) => ({ ...prev, [acc.id]: patch }));
    try {
      let resp = await usageFlow(acc.id);
      if (!isUnauth(resp)) {
        if (resp.json?.plan) return setResult({ ok: true, data: resp.json });
        return setResult({ error: `pool-usage HTTP ${resp.status}` });
      }
      if (repairLocks.current[acc.id]) return;
      repairLocks.current[acc.id] = true;
      try {
        let tokens = null;
        try {
          tokens = await refreshFlow(acc.id);
          await vaultSet(acc.id, 'access', tokens.access_token);
          if (tokens.refresh_token) await vaultSet(acc.id, 'refresh', tokens.refresh_token);
        } catch { /* 落 ② */ }
        if (!tokens && acc.has_password) {
          try {
            tokens = await autoRelogin(acc.username, acc.id);
            await vaultSet(acc.id, 'access', tokens.access_token);
            if (tokens.refresh_token) await vaultSet(acc.id, 'refresh', tokens.refresh_token);
          } catch { /* 落 ③ */ }
        }
        if (tokens) {
          resp = await usageFlow(acc.id);
          if (!isUnauth(resp) && resp.json?.plan) return setResult({ ok: true, data: resp.json });
        }
        setResult({ need_login: true });
      } finally { delete repairLocks.current[acc.id]; }
    } catch (e) {
      setResult({ error: e?.auth ? '请先登录宿主' : (e.message || String(e)) });
    }
  }, []);

  const refreshAll = React.useCallback(async () => {
    setLoadingUsage(true);
    try {
      await Promise.all(accounts.map((a) => fetchOne(a)));
    } finally {
      setLoadingUsage(false);
      setUpdatedAt(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
    }
  }, [accounts, fetchOne]);

  const refreshOne = React.useCallback(async (id) => {
    const acc = accounts.find((a) => a.id === id);
    if (acc) await fetchOne(acc);
    setUpdatedAt(new Date().toLocaleTimeString('zh-CN', { hour12: false }));
  }, [accounts, fetchOne]);

  React.useEffect(() => { if (accounts.length) void refreshAll(); }, []);
  const kvDegraded = kvSource === 'cache' && accounts.length > 0;

  const doLogin = React.useCallback(async ({ username, password, label, remember }) => {
    setLoginBusy(true);
    setLoginErr('');
    try {
      const tokens = await loginFlow(username, password);
      let acc = accounts.find((a) => a.username === username);
      const isNew = !acc;
      if (isNew) acc = { id: newId(), username, label: '', obtained_at: 0, has_password: false };
      acc.label = label || acc.label || username;
      acc.obtained_at = Math.floor(Date.now() / 1000);
      acc.has_password = !!remember;
      await vaultSet(acc.id, 'access', tokens.access_token);
      if (tokens.refresh_token) await vaultSet(acc.id, 'refresh', tokens.refresh_token);
      if (remember) await vaultSet(acc.id, 'password', password, false);
      else await gw('/vault/remove', { id: vaultId(acc.id, 'password') }).catch(() => {});
      const next = isNew ? [...accounts, acc] : accounts.map((a) => (a.id === acc.id ? acc : a));
      persistAccounts(next);
      setShowLogin(false);
      setPrefill('');
      await fetchOne(acc);
    } catch (e) {
      setLoginErr(e.message || '登录失败');
    } finally { setLoginBusy(false); }
  }, [accounts, persistAccounts, fetchOne]);

  const doRemove = React.useCallback(async (id) => {
    if (!window.confirm('删除该账号的凭证与记住的密码？')) return;
    await vaultRemoveAll(id);
    persistAccounts(accounts.filter((a) => a.id !== id));
    setUsages((prev) => { const n = { ...prev }; delete n[id]; return n; });
  }, [accounts, persistAccounts]);

  const relogin = React.useCallback((acc) => {
    setShowLogin(true);
    setPrefill(acc.username);
  }, []);

  const totals = React.useMemo(() => {
    const t = { used5: 0, limit5: 0, used7: 0, limit7: 0, n: 0, failed: 0, byAccount: [] };
    for (const a of accounts) {
      const u = usages[a.id];
      const okU = u && !u.error && !u.need_login && Array.isArray(u.data?.pools);
      if (okU) {
        t.n += 1;
        const row = { label: a.label || a.username, rem5: 0, rem7: 0 };
        for (const p of u.data.pools) {
          t.used5 += Number(p.window_5h?.used ?? 0); t.limit5 += Number(p.window_5h?.limit ?? 0);
          t.used7 += Number(p.window_7d?.used ?? 0); t.limit7 += Number(p.window_7d?.limit ?? 0);
          row.rem5 += Number(p.window_5h?.remaining ?? 0);
          row.rem7 += Number(p.window_7d?.remaining ?? 0);
        }
        t.byAccount.push(row);
      } else if (u) t.failed += 1; // 已取数但失败/失效——不计入合计，但显式提示
    }
    return t;
  }, [accounts, usages]);

  const needLoginCount = accounts.filter((a) => usages[a.id]?.need_login).length;

  return h('div', { className: 'snu-root' },
    h('div', { className: 'snu-head' },
      h('div', { className: 'snu-h1' }, 'SenseNova 用量'),
      h('span', { className: 'snu-badge' }, '经 http-gateway 转发')),
    h('div', { className: 'snu-actions' },
      h('button', { className: 'snu-btn', onClick: () => { setShowLogin((v) => !v); setLoginErr(''); } }, '＋ 添加账号'),
      h('button', {
        className: 'snu-btn',
        disabled: loadingUsage || !accounts.length,
        onClick: () => { void refreshAll(); },
      }, loadingUsage ? '刷新中…' : '⟳ 全部刷新')),
    showLogin && h(LoginForm, { onSubmit: doLogin, busy: loginBusy, err: loginErr, prefill }),
    accounts.length === 0 && h('div', { className: 'snu-empty' }, '还没有账号，点「添加账号」登录第一个'),
    kvDegraded && h('div', { className: 'snu-empty', style: { borderColor: 'var(--plite-warning)' } },
      '⚠ 宿主 kv 存储不可用，账号列表仅存本机（换设备需重新登录）。恢复后自动同步。'),
    accounts.map((a) => h(AccountCard, {
      key: a.id, acct: a, usage: usages[a.id], tick,
      busy: loadingUsage,
      onRefresh: (id) => { void refreshOne(id); },
      onRemove: (id) => { void doRemove(id); },
      onRelogin: relogin,
    })),
    accounts.length > 0 && h('div', { className: 'snu-summary' },
      ['5h', '7d'].map((k) => {
        const used = k === '5h' ? totals.used5 : totals.used7;
        const limit = k === '5h' ? totals.limit5 : totals.limit7;
        const rem = Math.max(0, limit - used);
        const p = pctOf(used, limit);
        return h('div', { key: k, className: 'snu-sum-row' },
          h('span', { className: 'snu-wlab' }, k),
          h('div', { className: 'snu-sum-bar' },
            h('div', { className: fillClass(p), style: { width: `${Math.max(2, p).toFixed(1)}%` } })),
          h('span', { className: 'snu-sum-vals' },
            h('b', { className: 'snu-ok' }, fmtCompact(rem)), ' 剩',
            ` · 用 ${fmtCompact(used)}/${fmtCompact(limit)}`,
            limit > 0 ? `（${p.toFixed(1)}%）` : ''));
      }),
      totals.byAccount.length > 1 && h('div', { className: 'snu-sum-accts' },
        totals.byAccount.map((r) => h('div', { key: r.label, className: 'snu-sum-acct' },
          h('span', { className: 'snu-sum-name' }, r.label),
          h('span', { className: 'snu-sum-acct-vals' },
            `5h ${fmtCompact(r.rem5)}`, h('span', null, ' · '), `7d ${fmtCompact(r.rem7)}`)))),
      h('div', { className: 'snu-sum-meta' },
        `已取数 ${totals.n}/${accounts.length}`
        + (totals.failed > 0 ? ` · ⚠ ${totals.failed} 个未计入合计（失效/失败）` : ''))),
    h('div', { className: 'snu-foot' },
      (updatedAt ? `更新于 ${updatedAt}` : '')
      + (needLoginCount > 0 ? ` · ⚠ ${needLoginCount} 个账号需重新登录` : '')),
    h('div', { className: 'snu-foot' }, 'token/密码只存宿主 vault · 账号索引存宿主 kv · 换设备免重登'));
}

export default {
  manifest: {
    id: 'sensenova-usage',
    name: 'SenseNova 用量',
    version: '1.3.0',
    description: 'SenseNova 多账户 Token Plan 用量看板（纯 UI，经 http-gateway 转发与 vault 保管）',
    capabilities: [],
    provides: [],
    events: [],
    requires: [],
    contributes: {
      slots: [{ slot: 'panel', component: 'SenseNovaPanel', order: 21, title: '用量' }],
    },
  },
  setup() { /* 纯 UI；无宿主 cap 需求 */ },
};
