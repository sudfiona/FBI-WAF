// Credentials live only in this module's memory. Never use the browser's HTTP
// auth cache, storage, URLs, DOM attributes, analytics, or console logging.
let authorization = '';
let generation = 0;
const pending = new Set();
export class APIError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
export function setCredentials(user, password) {
  clearCredentials();
  if (!user || user.includes(':')) throw new Error('用户名不能为空或包含冒号。');
  const bytes = new TextEncoder().encode(`${user}:${password}`);
  authorization = `Basic ${btoa(Array.from(bytes, b => String.fromCharCode(b)).join(''))}`;
}
export function clearCredentials() {
  authorization = ''; generation++;
  for (const controller of pending) controller.abort();
  pending.clear();
}
export function isAuthenticated() { return authorization !== ''; }
export async function api(path, { method = 'GET', body, signal } = {}) {
  if (!authorization) throw new APIError(401, '请先使用管理账户登录。');
  if (!path.startsWith('/api/') || path.startsWith('//')) throw new Error('仅允许请求同源管理 API。');
  const controller = new AbortController();
  const currentGeneration = generation;
  const timeout = setTimeout(() => controller.abort(), 25000);
  const abort = () => controller.abort();
  signal?.addEventListener('abort', abort, { once: true });
  if (signal?.aborted) controller.abort();
  pending.add(controller);
  try {
    const headers = { 'Authorization': authorization, 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' };
    const options = { method, headers, credentials: 'omit', cache: 'no-store', redirect: 'error', signal: controller.signal };
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(body); }
    const response = await fetch(path, options);
    const text = await response.text();
    if (currentGeneration !== generation) throw new APIError(401, '当前会话已退出，请重新登录。');
    let json;
    try { json = text ? JSON.parse(text) : null; } catch { /* Old APIs return plain-text errors. */ }
    if (!response.ok) {
      const reason = json?.msg || text.trim().slice(0, 500) || response.statusText;
      const isConsoleWaf = response.status === 403 && (String(json?.rule_id || '').startsWith('console-waf/') || reason.startsWith('控制台防护拦截'));
      const prefix = isConsoleWaf ? '' : { 401: '认证失败，请重新登录', 403: '没有操作权限或当前来源 IP 不在管理白名单', 409: '配置冲突，请刷新后重试', 429: '请求过于频繁，请稍后再试', 404: '接口或资源不存在' }[response.status];
      throw new APIError(response.status, `${prefix ? prefix + '：' : ''}${reason}`);
    }
    if (json === undefined || (json === null && text)) throw new APIError(response.status, 'API 返回了非 JSON 内容，请检查服务端路由。');
    if (path.startsWith('/api/v1/')) {
      if (!json || typeof json.code !== 'number' || !Object.hasOwn(json, 'data')) throw new APIError(502, 'API 返回结构不符合 v1 契约。');
      if (json.code >= 400) throw new APIError(json.code, json.msg || '操作失败');
      return json.data;
    }
    return json;
  } catch (error) {
    if (error.name === 'AbortError') throw new APIError(0, '请求已取消或超过 25 秒，请检查网络后重试。');
    if (error instanceof TypeError) throw new APIError(0, '无法连接管理 API，请检查服务状态和网络连接。');
    throw error;
  } finally {
    clearTimeout(timeout); pending.delete(controller); signal?.removeEventListener('abort', abort);
  }
}
