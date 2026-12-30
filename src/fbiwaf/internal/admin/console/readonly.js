// Separate GET-only presentation: never import the administrative page renderers.
import { el, append, button, badge, notice, panel, field, table, jsonDetails, number, date, showDialog, busy, verdictBadge, riskBadge } from './ui.js';

export const readOnlyNavItems = [['sites', 'sites', '授权站点'], ['alerts', 'alerts', '只读告警']];
export const readOnlyPageInfo = {
  sites: ['授权站点', '仅查看账户授权范围内的站点摘要，不提供配置或编辑动作。', 'READ-ONLY APPLICATIONS'],
  alerts: ['只读告警', '查看授权范围内的告警与 Trace 裁决元数据，不修改告警或提交反馈。', 'READ-ONLY ALERTS'],
};
export const isReadOnly = principal => principal?.role === 'auditor' || principal?.role === 'analyst';
export const readOnlyRoute = candidate => Object.hasOwn(readOnlyPageInfo, candidate) ? candidate : 'sites';
function rows(value, key) {
  if (!value || !Array.isArray(value[key])) throw new Error(`只读 API 返回结构无效：缺少 ${key} 列表。`);
  return value[key];
}
function tracePath(value) {
  const trace = value.trim();
  if (!trace || trace.length > 128 || /[/\\]/.test(trace) || trace === '.' || trace === '..') throw new Error('Trace ID 需为 1–128 个字符，且不能包含路径分隔符或为相对路径。');
  return '/api/v1/evidence/' + encodeURIComponent(trace);
}
function showError(target, error) {
  const n = notice(error.message || String(error), 'error'); n.setAttribute('role', 'alert'); target.replaceChildren(n);
}
function evidenceLookup(ctx) {
  const form = el('form', 'stack'); const trace = field('Trace ID', '', { required: true, maxLength: 128, mono: true, placeholder: '输入需要查询的 Trace ID', hint: '仅查询已授权站点的本地裁决元数据；不代表完整请求或完整 Trace。' });
  const feedback = el('div'); const submit = button('查询证据元数据', null, 'primary'); submit.type = 'submit';
  append(form, trace.wrap, feedback, append(el('div', 'actions'), submit));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!form.reportValidity() || !ctx.active()) return;
    await busy(submit, async () => {
      feedback.replaceChildren();
      try {
        const path = tracePath(trace.input.value); const result = await ctx.get(path);
        if (!ctx.active() || !form.isConnected) return;
        if (!result || typeof result !== 'object') throw new Error('证据 API 未返回有效元数据。');
        showDialog('Trace 裁决元数据', append(el('div', 'stack'), notice('以下内容为服务端返回的授权范围元数据；链校验标志不代表完整 Trace。', 'warning'), jsonDetails(result, '展开服务端证据元数据')));
        const n = notice('证据元数据已读取。', 'success'); n.setAttribute('role', 'status'); feedback.replaceChildren(n);
      } catch (error) {
        if (!ctx.active() || !form.isConnected) return;
        if (error.status === 401) { ctx.expire(error.message); return; }
        showError(feedback, error);
      }
    });
  });
  return panel('按 Trace 查询证据', '使用相同的只读授权范围；未找到、权限不足、校验繁忙及网络错误均会明确显示。', append(el('div', 'panel-body'), form));
}
async function sites(target, ctx) {
  const [result, tenantResult] = await Promise.all([ctx.get('/api/v1/sites'), ctx.get('/api/v1/tenants')]);
  if (!ctx.active()) return;
  const tenants = new Map(rows(tenantResult, 'tenants').map(t => [t.id, t.name || t.id]));
  const summaries = rows(result, 'sites');
  const data = summaries.map(site => [append(el('div'), el('strong', '', site.name || site.id), el('div', 'sub mono', site.id)), tenants.get(site.tenant_id) || site.tenant_id || '—', Array.isArray(site.domains) ? site.domains.join('、') : '—', badge(({ block: '阻断', monitor: '观察', off: '停用' })[site.mode] || site.mode || '未知', site.mode === 'off' ? '' : 'info')]);
  target.replaceChildren(append(el('div', 'stack'), notice('当前为只读会话，仅显示服务端授权的站点摘要。', 'info'), panel('授权业务站点', `${number(summaries.length)} 个可见站点 · 不包含回源或敏感配置`, table(['站点名称 / ID', '所属租户', '接入域名', '防护模式'], data, '当前授权范围暂无站点')), evidenceLookup(ctx)));
}
async function alerts(target, ctx) {
  const limit = 100; const rawOffset = Number(ctx.params.get('offset') || 0);
  const offset = Number.isSafeInteger(rawOffset) && rawOffset >= 0 && rawOffset <= 10000 ? rawOffset : 0;
  const result = await ctx.get(`/api/v1/alerts?limit=${limit}&offset=${offset}`);
  if (!ctx.active()) return;
  const alerts = rows(result, 'alerts');
  if (!Number.isSafeInteger(result.total) || result.total < 0) throw new Error('只读 API 返回结构无效：告警 total 必须为非负整数。');
  const data = alerts.map(alert => [el('span', 'mono', alert.trace_id || '—'), alert.site_id, verdictBadge(alert.verdict), riskBadge(alert.risk_level), number(alert.score, 3), number(alert.count), alert.status || '—', date(alert.updated_at || alert.created_at)]);
  const previous = button('上一页', () => ctx.navigate('alerts', { offset: Math.max(0, offset - limit) }), 'sm'); previous.disabled = offset === 0;
  const next = button('下一页', () => ctx.navigate('alerts', { offset: offset + limit }), 'sm'); next.disabled = offset + alerts.length >= result.total || offset + limit > 10000 || alerts.length === 0;
  target.replaceChildren(append(el('div', 'stack'), notice('当前为只读会话，不提供处理、标记误报或样本反馈操作。', 'info'), panel('授权告警', `范围内共 ${number(result.total)} 条 · 当前返回 ${number(alerts.length)} 条 · 偏移 ${number(offset)}`, table(['TRACE ID', '站点', '裁决', '风险', '得分', '次数', '状态', '更新时间'], data, '当前授权范围暂无告警'), append(el('div', 'actions'), previous, next)), evidenceLookup(ctx)));
}
export async function renderReadOnlyPage(name, target, ctx) {
  // The allow-list is enforced again here, not only by navigation visibility.
  await (readOnlyRoute(name) === 'alerts' ? alerts : sites)(target, ctx);
}
