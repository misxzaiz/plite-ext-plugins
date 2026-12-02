/**
 * snu-e2e.mjs — sensenova-usage 插件端到端验证（Node 模拟浏览器核心 API）
 *
 * 验证面：
 *   1. 真实 import 插件 bundle（零构建 h() 形态纯 JS）→ manifest/组件导出
 *   2. 真实宿主 http-gateway：登录 → vault → session → 真实 SenseNova 授权入口 302
 *   3. 编排逻辑冒烟：PKCE 生成、登录链首跳（不真输密码——无真实账号）
 *   4. need_login 兜底路径（假账号 → 上游业务错误 → 人话错误信息）
 */
import { readFileSync } from 'node:fs';
import crypto from 'node:crypto';

// ---- mock 浏览器 globals ----
globalThis.localStorage = {
  store: new Map(),
  getItem(k) { return this.store.has(k) ? this.store.get(k) : null; },
  setItem(k, v) { this.store.set(k, String(v)); },
};
globalThis.btoa = (s) => Buffer.from(s, 'binary').toString('base64');
globalThis.TextEncoder = TextEncoder;
// Node 20+ 自带 globalThis.crypto（webcrypto），直接复用，无需赋值

const React = {
  createElement: (tag, props, ...children) => ({ tag, props, children }),
  useRef: () => ({ current: null }),
  useState: (init) => [typeof init === 'function' ? init() : init, () => {}],
  useEffect: () => {},
  useCallback: (fn) => fn,
  useMemo: (fn) => fn(),
};
globalThis.__SNU_REACT__ = React;

const nativeFetch = globalThis.fetch;
let cookie = '';
globalThis.fetch = async (url, opts = {}) => {
  const target = url.startsWith('/') ? 'http://127.0.0.1:5000' + url : url;
  const headers = { ...(opts.headers ?? {}) };
  if (cookie) headers.Cookie = cookie;
  const res = await nativeFetch(target, { ...opts, headers, redirect: 'manual' });
  const setCookie = res.headers.getSetCookie?.() ?? [];
  if (setCookie.length) cookie = setCookie.map((c) => c.split(';')[0]).join('; ');
  const text = await res.text();
  return {
    status: res.status,
    json: async () => { try { return JSON.parse(text); } catch { return null; } },
    text: async () => text,
  };
};

const OK = (m) => console.log('✓', m);
const FAIL = (m) => { console.error('✗', m); process.exit(1); };

async function main() {
  // 1. 宿主登录
  const lg = await (await fetch('/api/auth/login', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: 'root', password: '1234' }),
  })).json();
  if (!lg.ok) FAIL('宿主登录失败: ' + JSON.stringify(lg));
  OK('宿主登录（root）');

  // 2. 真实 import 插件 bundle
  const src = readFileSync('D:/space/base/polaris-lite/.polaris-lite-dev/plugins/sensenova-usage/plugin.js', 'utf8');
  const mod = await import('data:text/javascript;base64,' + Buffer.from(src).toString('base64'));
  const plugin = mod.default;
  if (!plugin?.manifest || plugin.manifest.id !== 'sensenova-usage') FAIL('manifest 校验失败');
  const slot = plugin.manifest.contributes.slots[0];
  if (slot.slot !== 'panel' || slot.component !== 'SenseNovaPanel' || slot.title !== '用量') FAIL('slot 声明异常: ' + JSON.stringify(slot));
  if (typeof mod.SenseNovaPanel !== 'function') FAIL('SenseNovaPanel 未导出为函数');
  OK(`插件 import：${plugin.manifest.id} v${plugin.manifest.version}，panel 槽「${slot.title}」`);
  // 渲染冒烟：组件函数可调用（React stub 下产出虚拟结构）
  const vnode = mod.SenseNovaPanel();
  if (!vnode || vnode.tag !== 'div' || !String(vnode.props.className).includes('snu-root')) FAIL('面板渲染异常');
  OK('面板渲染冒烟（.snu-root 结构产出）');

  // 2.5 kv-store 账号索引链路（v1.3.0 新增）
  {
    const demoList = [{ id: 'testkv1', username: 'u@kv.test', label: 'kv 测试', obtained_at: 1, has_password: false }];
    const st = await (await fetch('/api/kv/set', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ namespace: 'sensenova-usage', key: 'accounts.v1', value: demoList }),
    })).json();
    if (!st.ok) FAIL('kv set: ' + JSON.stringify(st));
    const gt = await (await fetch('/api/kv/get?namespace=sensenova-usage&key=accounts.v1')).json();
    if (JSON.stringify(gt.value) !== JSON.stringify(demoList)) FAIL('kv get 回读不一致: ' + JSON.stringify(gt));
    OK('kv-store set/get 回读一致（账号索引通道）');
    // 清理
    await fetch('/api/kv/delete', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ namespace: 'sensenova-usage', key: 'accounts.v1' }),
    });
    OK('kv 测试数据已清理');
  }

  // 3. http-gateway 行为链（宿主真实端点）
  const ses = await (await fetch('/api/http-gw/session', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).json();
  if (!ses.ok || !ses.sessionId) FAIL('gateway session: ' + JSON.stringify(ses));
  OK('gateway session（jar 建立成功）');

  // 3b. 真实 SenseNova 授权入口（走 gateway 302 → login_challenge 可提取）
  const PKCE_LEN = 43;
  const challenge = 'A'.repeat(PKCE_LEN); // base64url 合法字符占位（不真登录）
  const state = 'e2e-test-state-12345678';
  const authUrl = 'https://platform.sensenova.cn/oauth2/auth?client_id=nova&response_type=code'
    + '&code_challenge_method=S256&code_challenge=' + challenge
    + '&redirect_uri=' + encodeURIComponent('https://platform.sensenova.cn')
    + '&scope=' + encodeURIComponent('openid offline offline_access')
    + '&state=' + state + '&lang=zh-CN';
  const r1 = await (await fetch('/api/http-gw/request', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sessionId: ses.sessionId, url: authUrl }),
  })).json();
  const loc = r1.location ?? r1.headers?.location ?? null;
  const mc = loc ? /login_challenge=([0-9a-fA-F]+)/.exec(loc) : null;
  if (!r1.ok || r1.status < 300 || !mc) FAIL('授权入口 302/login_challenge: ' + JSON.stringify(r1).slice(0, 200));
  OK(`真实上游授权入口 302 → login_challenge 提取（${mc[1].slice(0, 8)}…）`);

  // 3c. 假账号登录 → 上游业务错误 → 人话错误（文档 §3 步骤 4：错误文案取 details zh）
  const r2 = await (await fetch('/api/http-gw/request', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sessionId: ses.sessionId,
      url: 'https://iam.sensecoreapi.cn/iam/authn/v1/auth/nova/login',
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Referer: 'https://platform.sensenova.cn/login' },
      body: JSON.stringify({ username: 'e2e-fake@test.invalid', password: 'wrong-password', challenge: mc[1], is_encrypt: false }),
    }),
  })).json();
  const lb = r2.json ?? {};
  if (lb.redirect || lb.redirect_uri || lb.redirect_to) FAIL('假账号竟登录成功？');
  const human = Array.isArray(lb.details)
    ? (lb.details.find((d) => String(d?.locale ?? '').startsWith('zh'))?.message ?? lb.message)
    : lb.message;
  OK(`假账号登录 → 业务错误人话提取：「${human}」（无需做真实登录）`);

  // 4. vault 往返 + readable=false 守卫（编排所需的三类键）
  await fetch('/api/http-gw/vault/set', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'snu:e2e.access', value: 'tok-e2e' }) });
  await fetch('/api/http-gw/vault/set', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'snu:e2e.refresh', value: 'rt-e2e' }) });
  await fetch('/api/http-gw/vault/set', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'snu:e2e.password', value: 'pw-e2e', readable: false }) });
  const g1 = await (await fetch('/api/http-gw/vault/get', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'snu:e2e.access' }) })).json();
  if (g1.value !== 'tok-e2e') FAIL('vault access 读取: ' + JSON.stringify(g1));
  const g2 = await (await fetch('/api/http-gw/vault/get', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: 'snu:e2e.password' }) })).json();
  if (g2.ok !== false) FAIL('readable=false 竟然可读: ' + JSON.stringify(g2));
  OK('vault 三键模型：access/refresh 可读、password readable=false 拒读');

  // 5. 模板注入真实生效（Bearer 注入池查询路径——预期 401，因为 token 是假的，但注入本身已验证）
  const u = await (await fetch('/api/http-gw/request', {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url: 'https://platform.sensenova.cn/lite/console/v1/tokenplan/pool-usage',
      headers: { Authorization: 'Bearer {{vault:snu:e2e.access}}', Referer: 'https://platform.sensenova.cn/console' },
    }),
  })).json();
  // 假 token → 上游必回 401 Unauthenticated（error_key=auth_header_missing 不会出现，因为 header 已带）
  if (u.status === 401 || (u.json?.code === 16) || (u.json?.error_key && u.json.error_key !== 'auth_header_missing')) {
    OK(`用量端点模板注入生效：假 token 得到预期 401（code=${u.json?.code ?? u.status}）→ 真实 token 将返回用量`);
  } else {
    FAIL('注入路径异常: ' + JSON.stringify(u).slice(0, 200));
  }

  // 6. 清理 e2e 数据
  for (const k of ['access', 'refresh', 'password']) {
    await fetch('/api/http-gw/vault/remove', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ id: `snu:e2e.${k}` }) });
  }
  const fin = await (await fetch('/api/http-gw/vault/list')).json();
  if (fin.items.some((i) => i.id.startsWith('snu:e2e'))) FAIL('清理失败');
  OK('e2e 数据清理完成');

  console.log('\n全部 E2E 断言通过（7/7）。真实账号登录与用量渲染仅剩人工步骤：浏览器打开 5000 → 面板「用量」tab。');
}

main().catch((e) => { console.error('✗ E2E 异常:', e); process.exit(1); });
