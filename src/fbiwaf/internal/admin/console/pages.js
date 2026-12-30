import { pageInfo17C, renderPage17C } from './pages_17c.js';
import { pageInfoSafeLine, renderPageSafeLine } from './pages_safeline.js';
import { api } from './api.js';
import { el, append, icon, button, badge, notice, empty, panel, field, checkbox, toggle, table, jsonDetails, number, date, lines, list, showDialog, confirmAction, busy, formFeedback, verdictBadge, riskBadge, sourceNames } from './ui.js';

export const pageInfo = {
  dashboard: ['监控大屏', '实时监控中心：流量、拦截、攻击源与核心安全防线状态一览。', 'MONITORING DASHBOARD'],
  sites: ['防护应用', '管理业务入口、回源地址、HTTPS 加密与运行模式，点击应用进入 8 大 Tab 详情工作台。', 'APPLICATIONS'],
  tamper: ['网页防篡改', '核对静态内容基线元数据，人工批准可信发布内容并支持自动恢复。', 'CONTENT INTEGRITY'],
  policy: ['融合策略', '七类检测能力共用 PolicyIR 策略快照，以证据融合完成裁决。', 'FUSION POLICY'],
  alerts: ['融合告警', '一条主告警，多模块证据；以 trace_id 追踪完整裁决与误报标注。', 'THREAT OPERATIONS'],
  samples: ['样本与反馈', '查看脱敏标注、补录漏报，导出供人工治理与自学习的模型数据。', 'FEEDBACK DATA'],
  acl: ['黑白名单', '统一管理全局 IP / URL / UA 黑白名单与访问限制。', 'ACCESS CONTROL'],
  rules: ['底层规则中心', '查询实际加载 SecLang / CRS 规则，持久化管理启用状态。', 'DETECTION RULES'],
  probes: ['探针与节点', '管理 RASP 运行时探针、HIPS 主机行为与边缘节点集群。', 'RUNTIME & CLUSTER'],
  system: ['系统信息', '读取本机资源、运行信息、内核装载与自检状态。', 'SYSTEM INFO'],
  settings: ['拦截页面与通用设置', '统一设置拦截页、人机验证页、等候室品牌及全局运行参数。', 'SETTINGS & BLOCK PAGES'],
  ...pageInfo17C,
  ...pageInfoSafeLine,
};
const sitePath = id => `/api/v1/sites/${encodeURIComponent(id)}`;
const modeName = x => ({ block: '阻断', monitor: '观察', off: '停用' }[x] || x || '继承全局');
const runName = x => ({ reverse_proxy: '反向代理', mirror: '旁路镜像', cloud_gateway: '云网关' }[x] || x || '反向代理');
const modeChoices = [['block', '阻断模式'], ['monitor', '观察模式'], ['off', '停用防护']];
const runChoices = [['reverse_proxy', '反向代理阻断'], ['mirror', '旁路镜像审计'], ['cloud_gateway', '云网关转发']];
const showMessage = (target, message, type = 'success') => { target.replaceChildren(notice(message, type)); target.firstChild.setAttribute('role', 'status'); };
function submitButton(text) { const b = button(text, null, 'primary'); b.type = 'submit'; return b; }
function metric(label, value, note, iconName) {
  return append(el('div', 'panel metric'), append(el('div', 'metric-top'), el('span', '', label), append(el('span', 'metric-icon'), icon(iconName))), el('div', 'metric-value', value), el('div', 'metric-note', note));
}
function bar(label, value, max, cls = '') {
  const progress = el('progress'); progress.max = Math.max(1, max || 0); progress.value = value || 0; progress.setAttribute('aria-label', `${label}：${number(value)}`); progress.className = `bar-progress ${cls}`;
  return append(el('div', 'bar-row'), el('span', '', label), progress, el('strong', '', number(value)));
}
function definition(pairs) {
  const dl = el('dl', 'detail-list'); for (const [label, value] of pairs) append(dl, el('dt', '', label), append(el('dd'), value instanceof Node ? value : el('span', '', value ?? '—'))); return dl;
}
export async function renderPage(name, target, ctx) {
  if (await renderPageSafeLine(name, target, ctx)) return;
  if (await renderPage17C(name, target, ctx)) return;
  await ({ dashboard, sites, tamper, policy, alerts, samples, acl, rules, probes, system, settings }[name] || dashboard)(target, ctx);
}

async function dashboard(target, ctx) {
  const [ovRes, anRes, sitesRes, fhRes, semRes, acmeRes, certRes, alertRes] = await Promise.allSettled([
    ctx.get('/api/v1/stats/overview'),
    ctx.get('/api/v1/analytics/overview'),
    ctx.get('/api/v1/sites'),
    ctx.get('/api/v1/feedhub'),
    ctx.get('/api/v1/semantic-modules'),
    ctx.get('/api/v1/certs/acme'),
    ctx.get('/api/v1/system/console-cert'),
    ctx.get('/api/v1/alerts?limit=8'),
  ]);
  if (!ctx.active()) return;

  const overview = ovRes.status === 'fulfilled' ? (ovRes.value || {}) : {};
  const an = anRes.status === 'fulfilled' ? (anRes.value || {}) : {};
  const sitesList = sitesRes.status === 'fulfilled' ? list(sitesRes.value?.sites || sitesRes.value) : [];
  const fh = fhRes.status === 'fulfilled' ? (fhRes.value || {}) : {};
  const sem = semRes.status === 'fulfilled' ? (semRes.value || {}) : {};
  const acmeCerts = acmeRes.status === 'fulfilled' ? list(acmeRes.value?.items) : [];
  const consoleCert = certRes.status === 'fulfilled' ? (certRes.value || {}) : {};
  const alertResult = alertRes.status === 'fulfilled' ? (alertRes.value || {}) : {};

  const traffic = overview.traffic || {};
  const totalReq = Math.max(Number(an.requests_total || 0), Number(traffic.total || 0));
  const blockedReq = Math.max(Number(an.blocked_total || 0), Number(traffic.blocked || 0));
  const passedReq = Math.max(totalReq - blockedReq, Number(traffic.passed || 0));
  const passPct = totalReq > 0 ? ((passedReq / totalReq) * 100) : 100;
  const blockPct = totalReq > 0 ? ((blockedReq / totalReq) * 100) : 0;

  const activeFeeds = list(fh.sources).filter(s => s.status === 'active').length;
  const totalFeeds = list(fh.sources).length;
  const semEnabled = list(sem.modules).filter(m => m.mode && m.mode !== 'off').length;
  const semTotal = list(sem.modules).length || 15;
  const expiringCerts = acmeCerts.filter(c => c.days_left <= 30).length + (consoleCert.configured && consoleCert.days_left <= 30 ? 1 : 0);

  // 1) Compact Top Posture Bar (single crisp line, no repeated counts)
  const overviewBar = append(
    el('div', 'overview-bar'),
    append(
      el('div', 'overview-status'),
      badge(modeName(overview.mode), overview.mode === 'block' ? 'good' : 'warn', true),
      el('strong', '', `FBI-WAF v${overview.version || '1.3.1'}`),
      el('span', 'overview-sep', '·'),
      el('span', '', `已连续运行 ${number(overview.uptime_s)} 秒`),
      el('span', 'overview-sep', '·'),
      el('span', '', expiringCerts > 0 ? `${expiringCerts} 张证书即将到期` : '全部证书有效')
    ),
    append(
      el('div', 'actions'),
      button('模拟自检', () => ctx.navigate('tools'), 'sm'),
      button('证书管理', () => ctx.navigate('certs'), 'sm'),
      button('添加站点', () => siteEditor(null, ctx), 'sm primary')
    )
  );

  // 2) Unified 6-Column KPI Strip (single white surface divided by 1px vertical rules)
  const kpiCell = (label, value, meta, tone = '') => append(
    el('div', 'kpi-cell'),
    el('div', 'kpi-label', label),
    el('div', `kpi-num${tone ? ' ' + tone : ''}`, value),
    el('div', 'kpi-meta', meta)
  );
  const kpiStrip = append(
    el('div', 'kpi-strip'),
    kpiCell('实时 QPS', number(an.qps_5s || 0, 2), '5 秒滑动窗口'),
    kpiCell('累计请求', number(totalReq), `PV ${number(an.pv_total)} · UV ${number(an.uv_total)}`),
    kpiCell('安全拦截', number(blockedReq), `拦截占比 ${blockPct.toFixed(2)}%`, blockedReq > 0 ? 'bad' : ''),
    kpiCell('攻击源 IP', number(an.attack_ips), `总独立 IP ${number(an.unique_ips)}`, Number(an.attack_ips) > 0 ? 'warn' : ''),
    kpiCell('全球恶意 IP 库', number(fh.merged_ips), `CIDR ${number(fh.merged_cidrs)} · 特征 ${number(fh.merged_signatures)}`, 'good'),
    kpiCell('受保护站点', number(sitesList.length), `规则 ${number(overview.rules?.rules)} 条 · 语义 ${semEnabled}/${semTotal}`)
  );

  // 3) Left: Stacked Traffic Verdict + Flat 4-Column Error Metrics (zero nested cards)
  const stacked = el('div', 'stacked-bar');
  const segPass = el('div', 'stacked-seg-pass'); segPass.style.width = `${totalReq > 0 ? passPct : 100}%`;
  const segBlock = el('div', 'stacked-seg-block'); segBlock.style.width = `${totalReq > 0 ? blockPct : 0}%`;
  append(stacked, segPass, segBlock);

  const inlineMetric = (k, v) => append(el('div', 'inline-metric'), el('span', 'inline-metric-k', k), el('span', 'inline-metric-v', v));
  const trafficBody = append(
    el('div', 'panel-body'),
    stacked,
    append(
      el('div', 'stacked-legend'),
      append(el('span', 'legend-item'), el('span', 'legend-swatch pass'), el('span', '', `正常放行 ${number(passedReq)} (${passPct.toFixed(1)}%)`)),
      append(el('span', 'legend-item'), el('span', 'legend-swatch block'), el('span', '', `主动拦截 ${number(blockedReq)} (${blockPct.toFixed(1)}%)`))
    ),
    append(
      el('div', 'inline-metrics'),
      inlineMetric('上游 4xx 错误率', `${number(an.err_4xx_rate, 2)}%`),
      inlineMetric('WAF 4xx 拦截率', `${number(an.block_4xx_rate, 2)}%`),
      inlineMetric('5xx 服务异常率', `${number(an.err_5xx_rate, 2)}%`),
      inlineMetric('CC 限流 / 封禁', `${number(overview.cc?.limited)} / ${number(overview.cc?.banned)}`)
    )
  );

  // 4) Right: Clean Clickable Defense Health Rows (1px dividers, no nested borders/buttons)
  const cleanRow = (title, sub, statusText, tone, page) => {
    const r = el('button', 'clean-row');
    r.type = 'button';
    r.addEventListener('click', () => ctx.navigate(page));
    append(r,
      append(el('div', 'clean-row-main'), el('div', 'clean-row-title', title), el('div', 'clean-row-sub', sub)),
      append(el('div', 'clean-row-right'), badge(statusText, tone), el('span', 'clean-chevron', '›'))
    );
    return r;
  };
  const healthList = append(
    el('div', 'clean-list'),
    cleanRow('语义分析引擎', `${semEnabled} / ${semTotal} 类攻击检测模块运行中 · 模板 ${sem.template || 'default'}`, '运行正常', 'good', 'semantic'),
    cleanRow('全球开源威胁情报中心', `活跃 ${activeFeeds}/${totalFeeds} 源 · ${number(fh.merged_ips)} IP · ${number(fh.kev_count)} KEV`, fh.stale_sources > 0 ? `${fh.stale_sources} 源异常` : '全部同步', fh.stale_sources > 0 ? 'warn' : 'good', 'feedhub'),
    cleanRow('HTTPS 证书管理', `站点托管 ${acmeCerts.length} 张 · 控制台剩余 ${number(consoleCert.days_left)} 天`, expiringCerts > 0 ? `${expiringCerts} 张待续签` : '状态健康', expiringCerts > 0 ? 'warn' : 'good', 'certs'),
    cleanRow('流量防护与自定义规则', `CC 挑战通过 ${number(overview.cc?.challenge_passed)} 次 · 等候室与防重放就绪`, '已就绪', 'info', 'traffic')
  );

  // 5) Asymmetric Grid: Protected Sites (1.55fr) + Top URIs Ranked Bar List (1fr)
  const siteRows = sitesList.slice(0, 6).map(s => [
    append(el('div'), el('strong', '', s.name || s.id), el('div', 'sub mono', list(s.domains).join(', ') || s.id)),
    badge(modeName(s.mode), s.mode === 'off' ? '' : s.mode === 'monitor' ? 'warn' : 'good'),
    el('span', 'mono small', s.upstream || '—'),
    append(el('div', 'actions'), button('策略', () => ctx.navigate('policy', { site: s.id }), 'sm'), button('防护', () => ctx.navigate('traffic', { site: s.id }), 'sm')),
  ]);

  const topUris = list(an.top_uris).slice(0, 6);
  const maxUriCount = Math.max(...topUris.map(u => Number(u.count || 0)), 1);
  const uriRank = topUris.length
    ? append(el('div', 'rank-list'), ...topUris.map(u => {
        const row = el('div', 'rank-row');
        const bg = el('div', 'rank-bg');
        bg.style.width = `${Math.max(4, (Number(u.count || 0) / maxUriCount) * 100)}%`;
        append(row, bg, el('span', 'rank-path', u.key), el('span', 'rank-count', number(u.count)));
        return row;
      }))
    : empty('暂无访问流量', '业务流量接入后将自动展示高频受访路径');

  // 6) Recent Alerts Table
  const alertRows = list(alertResult.alerts).slice(0, 8).map(a => [
    el('span', 'mono', a.trace_id),
    a.site_id,
    verdictBadge(a.verdict),
    riskBadge(a.risk_level),
    el('span', 'small', date(a.updated_at || a.created_at)),
    button('详情', () => alertDetail(a, ctx), 'sm')
  ]);

  target.replaceChildren(append(
    el('div', 'stack'),
    overviewBar,
    kpiStrip,
    append(el('div', 'grid'),
      panel('流量裁决与错误率', '实时请求放行拦截占比与异常率', trafficBody, button('流量分析', () => ctx.navigate('analytics'), 'sm')),
      panel('核心防线状态', '点击任一防线直达配置页', healthList)
    ),
    append(el('div', 'grid-asymmetric'),
      panel('受保护业务站点', `共 ${sitesList.length} 个接入站点`, table(['站点 / 域名', '模式', '回源地址', '操作'], siteRows, '暂未配置站点，点击右上角「添加站点」接入业务'), button('全部站点', () => ctx.navigate('sites'), 'sm')),
      panel('热门受访路径', '按实时访问频次排序', uriRank, button('完整报表', () => ctx.navigate('analytics'), 'sm'))
    ),
    panel('最近安全告警', '按 trace 聚合的最新检测与阻断记录', table(['TRACE ID', '站点', '裁决', '风险', '时间', '操作'], alertRows, '当前暂无安全告警'), button('全部告警', () => ctx.navigate('alerts'), 'sm'))
  ));

  // Auto-refresh live KPI strip & verdict bar every 5 seconds while on dashboard
  const timer = setInterval(async () => {
    if (!ctx.active() || !kpiStrip.isConnected) { clearInterval(timer); return; }
    const [rOv, rAn, rFh] = await Promise.allSettled([
      ctx.get('/api/v1/stats/overview'),
      ctx.get('/api/v1/analytics/overview'),
      ctx.get('/api/v1/feedhub'),
    ]);
    if (!ctx.active() || !kpiStrip.isConnected) { clearInterval(timer); return; }
    const ov2 = rOv.status === 'fulfilled' ? (rOv.value || {}) : overview;
    const an2 = rAn.status === 'fulfilled' ? (rAn.value || {}) : an;
    const fh2 = rFh.status === 'fulfilled' ? (rFh.value || {}) : fh;
    const tr2 = ov2.traffic || {};
    const tot2 = Math.max(Number(an2.requests_total || 0), Number(tr2.total || 0));
    const blk2 = Math.max(Number(an2.blocked_total || 0), Number(tr2.blocked || 0));
    const pas2 = Math.max(tot2 - blk2, Number(tr2.passed || 0));
    const pPct2 = tot2 > 0 ? ((pas2 / tot2) * 100) : 100;
    const bPct2 = tot2 > 0 ? ((blk2 / tot2) * 100) : 0;
    kpiStrip.replaceChildren(
      kpiCell('实时 QPS', number(an2.qps_5s || 0, 2), '5 秒滑动窗口'),
      kpiCell('累计请求', number(tot2), `PV ${number(an2.pv_total)} · UV ${number(an2.uv_total)}`),
      kpiCell('安全拦截', number(blk2), `拦截占比 ${bPct2.toFixed(2)}%`, blk2 > 0 ? 'bad' : ''),
      kpiCell('攻击源 IP', number(an2.attack_ips), `总独立 IP ${number(an2.unique_ips)}`, Number(an2.attack_ips) > 0 ? 'warn' : ''),
      kpiCell('全球恶意 IP 库', number(fh2.merged_ips), `CIDR ${number(fh2.merged_cidrs)} · 特征 ${number(fh2.merged_signatures)}`, 'good'),
      kpiCell('受保护站点', number(sitesList.length), `规则 ${number(ov2.rules?.rules)} 条 · 语义 ${semEnabled}/${semTotal}`)
    );
    segPass.style.width = `${tot2 > 0 ? pPct2 : 100}%`;
    segBlock.style.width = `${tot2 > 0 ? bPct2 : 0}%`;
  }, 5000);
}

async function sites(target, ctx) {
  const result = await ctx.get('/api/v1/sites'); if (!ctx.active()) return;
  const items = list(result.sites);
  let viewMode = 'cards';
  let modeFilter = 'all';
  let query = '';
  const body = el('div');

  const search = el('input', 'sl-search-input');
  search.type = 'search';
  search.placeholder = '搜索站点名称、域名或回源地址…';

  const filterSeg = el('div', 'sl-seg-group');
  const btnCards = button('卡片视图', () => { viewMode = 'cards'; render(); }, 'sm primary');
  const btnTable = button('列表视图', () => { viewMode = 'table'; render(); }, 'sm');
  const addBtn = button('添加应用', () => siteEditor(null, ctx), 'primary sm', 'plus');

  const delSite = async (s, actionButton) => {
    if (!await confirmAction('删除站点', `确认删除「${s.name || s.id}」？相关域名将不再由此站点配置接入，操作会立即生效。`)) return;
    await busy(actionButton, async () => { try { await api(sitePath(s.id), { method: 'DELETE' }); ctx.toast('站点已删除。'); await ctx.reload(); } catch (e) { ctx.toast(e.message, 'error'); } });
  };

  function render() {
    filterSeg.replaceChildren();
    [['all', '全部'], ['block', '防护中'], ['monitor', '观察中'], ['off', '已停用']].forEach(([k, lbl]) => {
      const b = el('button', `sl-seg-btn${modeFilter === k ? ' active' : ''}`, lbl);
      b.type = 'button';
      b.addEventListener('click', () => { modeFilter = k; render(); });
      filterSeg.append(b);
    });
    btnCards.className = `btn sm${viewMode === 'cards' ? ' primary' : ''}`;
    btnTable.className = `btn sm${viewMode === 'table' ? ' primary' : ''}`;
    const q = query.trim().toLowerCase();
    const filtered = items.filter(s => {
      if (modeFilter !== 'all' && (s.mode || 'block') !== modeFilter) return false;
      if (q && !`${s.name || ''} ${s.id} ${list(s.domains).join(' ')} ${s.upstream || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });

    if (!filtered.length) {
      body.replaceChildren(empty('尚未匹配到防护应用', '点击右上角「添加应用」快速接入业务站点。'));
      return;
    }
    const upstreamSummary = s => {
      const ups = list(s.upstreams);
      if (ups.length > 1) {
        const hasHttp = ups.some(u => /^http:\/\//i.test(u.url || ''));
        const hasHttps = ups.some(u => /^https:\/\//i.test(u.url || ''));
        const proto = hasHttp && hasHttps ? 'HTTP+HTTPS共存' : (hasHttps ? 'HTTPS池' : 'HTTP池');
        return `${ups[0].url} 等 ${ups.length} 节点 (${proto})`;
      }
      return (ups[0] && ups[0].url) || s.upstream || '—';
    };
    const lbName = algo => ({
      weighted_round_robin: '加权轮询 WRR',
      wrr: '加权轮询 WRR',
      round_robin: '轮询 RR',
      rr: '轮询 RR',
      ip_hash: 'IP 哈希',
      least_conn: '最少连接',
      random: '加权随机',
    }[(algo || '').toLowerCase()] || '加权轮询 WRR');

    if (viewMode === 'cards') {
      const grid = el('div', 'sl-site-cards');
      filtered.forEach(s => {
        const card = el('article', 'sl-site-card');
        const initial = (s.name || s.id || 'S').trim().slice(0, 1).toUpperCase();
        const ups = list(s.upstreams);
        const hasHttp = ups.some(u => /^http:\/\//i.test(u.url || '')) || (!ups.length && /^http:\/\//i.test(s.upstream || ''));
        const hasHttps = ups.some(u => /^https:\/\//i.test(u.url || '')) || (!ups.length && /^https:\/\//i.test(s.upstream || ''));
        const head = append(
          el('div', 'sl-site-card-head'),
          append(el('div', 'sl-app-head-left'), el('div', 'sl-app-avatar', initial), append(el('div'), el('h3', '', s.name || s.id), el('div', 'mono small', list(s.domains).join(', ') || s.id))),
          badge(s.mode === 'block' ? '防护中' : s.mode === 'monitor' ? '观察中' : '已停用', s.mode === 'off' ? '' : s.mode === 'monitor' ? 'warn' : 'good', true)
        );
        const meta = append(
          el('div', 'sl-site-card-meta'),
          append(el('div', 'sl-meta-row'), el('span', '', '回源池 / 地址'), el('strong', 'mono', upstreamSummary(s))),
          s.upstream_host ? append(el('div', 'sl-meta-row'), el('span', '', '自定义回源 Host'), el('strong', 'mono', s.upstream_host)) : null,
          append(el('div', 'sl-meta-row'), el('span', '', '运行剖面'), el('span', '', `${runName(s.run_mode)}${ups.length > 1 ? ' · ' + lbName(s.load_balance) : ''}`)),
          append(el('div', 'sl-site-tags'),
            badge(s.force_https ? '强制 HTTPS' : 'HTTP/HTTPS 共存', s.force_https ? 'good' : 'info'),
            hasHttp && hasHttps ? badge('混合 HTTP+HTTPS 回源', 'good') : null,
            ups.length > 1 ? badge(`负载均衡 ${ups.length} 节点`, 'info') : null,
            s.upstream_host ? badge('自定义 Host', 'info') : null,
            s.dynamic ? badge('动态加密', 'info') : null,
            s.tamper ? badge(s.tamper_auto_restore ? '防篡改自愈' : '防篡改', 'info') : null,
            s.origin_auth_secret ? badge('HMAC隐身', 'good') : null,
            s.cc?.enabled ? badge('CC 防护', 'info') : null
          )
        );
        const foot = append(
          el('div', 'sl-site-card-foot'),
          button('详情配置 (8 Tab)', () => ctx.navigate('site_detail', { id: s.id }), 'primary sm'),
          button('日志', () => ctx.navigate('events', { site: s.id }), 'sm'),
          button('编辑', () => siteEditor(s.id, ctx), 'sm'),
          button('删除', ev => delSite(s, ev.currentTarget), 'sm danger')
        );
        append(card, head, meta, foot);
        grid.append(card);
      });
      body.replaceChildren(grid);
    } else {
      const rows = filtered.map(s => [
        append(el('div'), el('strong', '', s.name || s.id), el('div', 'sub mono', s.id)),
        list(s.domains).join('、'),
        append(el('div'), el('span', 'mono', upstreamSummary(s)), s.upstream_host ? el('div', 'sub mono', `Host: ${s.upstream_host}`) : null),
        append(el('div'), badge(modeName(s.mode), s.mode === 'off' ? '' : s.mode === 'monitor' ? 'warn' : 'good'), el('div', 'sub', s.fusion_enabled || s.fusion ? '统一融合路径' : '兼容检测路径')),
        `${runName(s.run_mode)}${list(s.upstreams).length > 1 ? ' · ' + lbName(s.load_balance) : ''}`,
        append(el('div', 'actions'),
          button('详情', () => ctx.navigate('site_detail', { id: s.id }), 'primary sm'),
          button('编辑', () => siteEditor(s.id, ctx), 'sm'),
          button('策略', () => ctx.navigate('policy', { site: s.id }), 'sm'),
          button('删除', ev => delSite(s, ev.currentTarget), 'sm danger')
        ),
      ]);
      body.replaceChildren(table(['站点名称 / ID', '接入域名', '回源地址 / Host', '防护状态', '运行模式 / 负载', '操作'], rows, '尚未配置站点'));
    }
  }

  search.addEventListener('input', () => { query = search.value; render(); });
  render();

  const toolbar = append(el('div', 'row'), search, filterSeg, el('div', 'spacer'), btnCards, btnTable, addBtn);
  target.replaceChildren(panel('防护应用管理', `共 ${items.length} 个已配置站点 · 支持多端口 HTTP+HTTPS 混合回源、自定义回源 Host 与 5 种负载均衡算法`, append(el('div', 'panel-body stack'), toolbar, body)));
}

async function siteEditor(id, ctx) {
  let original = null;
  if (id) { try { original = await api(sitePath(id)); } catch (e) { ctx.toast(e.message, 'error'); return; } }
  const s = original || {
    mode: 'block',
    run_mode: 'reverse_proxy',
    load_balance: 'weighted_round_robin',
    upstream_host_mode: 'upstream',
    upstream_host: '',
    force_https: false,
    domains: [],
    tags: [],
    upstreams: [{ url: 'http://127.0.0.1:8080', weight: 1, host: '', backup: false, max_fails: 3, fail_timeout_sec: 30, enabled: true }],
    ssl: { backend_tls_insecure: false },
    cc: { enabled: false, rps: 100, burst: 200, window_sec: 10, challenge: false, challenge_ttl: 1800, bot_verify: false, auto_ban_sec: 300 },
  };
  const initialTargets = list(s.upstreams).length
    ? list(s.upstreams).map(u => ({
        url: u.url || '',
        weight: Number(u.weight) > 0 ? Number(u.weight) : 1,
        host: u.host || '',
        backup: !!u.backup,
        max_fails: Number(u.max_fails) > 0 ? Number(u.max_fails) : 3,
        fail_timeout_sec: Number(u.fail_timeout_sec) > 0 ? Number(u.fail_timeout_sec) : 30,
        enabled: u.enabled !== false,
      }))
    : [{ url: s.upstream || 'http://127.0.0.1:8080', weight: 1, host: '', backup: false, max_fails: 3, fail_timeout_sec: 30, enabled: true }];

  const form = el('form', 'stack'); const grid = el('div', 'form-grid');
  const controls = {
    id: field('站点 ID', s.id, { required: true, pattern: '[A-Za-z0-9_.-]{1,64}', maxLength: 64, readOnly: !!id, hint: '1–64 位字母、数字、下划线、点或短横线。' }),
    name: field('站点名称', s.name, { required: true, maxLength: 128 }),
    domains: field('接入域名', list(s.domains).join('\n'), { multiline: true, required: true, full: true, hint: '每行一个域名；同一域名不能重复配置。' }),
    mode: field('防护模式', s.mode || 'block', { choices: modeChoices }),
    run_mode: field('运行模式', s.run_mode || 'reverse_proxy', { choices: runChoices, hint: '旁路镜像仅审计，不阻断、不自动拉黑。' }),
    load_balance: field('负载均衡算法', s.load_balance || 'weighted_round_robin', {
      choices: [
        ['weighted_round_robin', '平滑加权轮询（Smooth WRR · 推荐）'],
        ['round_robin', '标准轮询（Round Robin）'],
        ['ip_hash', '客户端 IP 哈希（会话保持）'],
        ['least_conn', '最少活跃连接（Least Conn）'],
        ['random', '加权随机（Weighted Random）'],
      ],
      hint: '多源站故障时自动剔除并无缝切换至健康主节点或备用节点。',
    }),
    upstream_host_mode: field('回源 Host 传递策略', s.upstream_host_mode || (s.upstream_host ? 'custom' : 'upstream'), {
      choices: [
        ['upstream', '默认使用回源节点地址'],
        ['custom', '自定义回源 Host（同步匹配 HTTPS SNI）'],
        ['client', '透传客户端请求 Host'],
      ],
    }),
    upstream_host: field('自定义回源 Host（可选）', s.upstream_host || '', { full: true, mono: true, placeholder: '例如：origin-internal.example.com 或 app.internal:8080', hint: '填写后将覆盖回源请求头 Host，并在访问 HTTPS 源站时自动设为 TLS SNI；单节点可单独覆盖。' }),
    tags: field('站点标签', list(s.tags).join('\n'), { multiline: true, hint: '每行一个标签。' }),
    whitelist: field('兼容路径白名单', list(s.whitelist).join('\n'), { multiline: true, hint: '每行一条路径；融合白名单请在融合策略中配置。' }),
    cert: field('TLS 证书文件', s.ssl?.cert_file, { hint: '服务端上的证书文件路径，HTTPS 接入时使用。' }),
    key: field('TLS 私钥文件', s.ssl?.key_file),
  };
  Object.values(controls).forEach(f => grid.append(f.wrap));

  // Multi-port & mixed HTTP/HTTPS upstream pool editor
  let upstreamItems = initialTargets.map(x => ({ ...x }));
  const poolWrap = el('div', 'stack scroll-box-sm');
  const parseParts = rawUrl => {
    const m = String(rawUrl || '').trim().match(/^(https?):\/\/(.*)$/i);
    if (m) return { scheme: m[1].toLowerCase(), addr: m[2] };
    return { scheme: 'http', addr: String(rawUrl || '').trim() };
  };
  const renderPool = () => {
    poolWrap.replaceChildren();
    upstreamItems.forEach((item, idx) => {
      const parts = parseParts(item.url);
      const card = el('div', 'sl-mod-card on stack');
      const schemeSel = field('回源协议', parts.scheme, { choices: [['http', 'HTTP (http://)'], ['https', 'HTTPS (https://)']] });
      const addrInp = field('源站地址与端口', parts.addr, { mono: true, required: true, placeholder: '10.0.1.10:8080 或 origin.internal:8443' });
      const weightInp = field('权重 (1–1000)', item.weight, { type: 'number', min: 1, max: 1000 });
      const hostInp = field('节点级自定义 Host（留空继承站点设置）', item.host || '', { mono: true, placeholder: '可选，覆盖全局回源 Host' });
      const mfInp = field('熔断失败阈值', item.max_fails || 3, { type: 'number', min: 1, max: 100 });
      const ftInp = field('冷却恢复秒数', item.fail_timeout_sec || 30, { type: 'number', min: 1, max: 3600 });
      const backupCk = checkbox('设为备用节点 (Backup)', !!item.backup, '仅当所有主节点异常时启用');
      const enabledCk = checkbox('参与负载调度', item.enabled !== false, '取消勾选可平滑摘流');

      const syncUrl = () => {
        const cleanAddr = addrInp.input.value.trim().replace(/^https?:\/\//i, '');
        item.url = `${schemeSel.input.value}://${cleanAddr}`;
      };
      schemeSel.input.addEventListener('change', syncUrl);
      addrInp.input.addEventListener('input', syncUrl);
      weightInp.input.addEventListener('input', () => { item.weight = Math.max(1, Math.min(1000, Number(weightInp.input.value) || 1)); });
      hostInp.input.addEventListener('input', () => { item.host = hostInp.input.value.trim(); });
      mfInp.input.addEventListener('input', () => { item.max_fails = Math.max(1, Number(mfInp.input.value) || 3); });
      ftInp.input.addEventListener('input', () => { item.fail_timeout_sec = Math.max(1, Number(ftInp.input.value) || 30); });
      backupCk.input.addEventListener('change', () => { item.backup = backupCk.input.checked; });
      enabledCk.input.addEventListener('change', () => { item.enabled = enabledCk.input.checked; });

      const delBtn = button('移除节点', () => {
        if (upstreamItems.length <= 1) { ctx.toast('至少需要保留 1 个回源节点', 'error'); return; }
        upstreamItems.splice(idx, 1);
        renderPool();
      }, 'sm danger');

      append(card,
        append(el('div', 'sl-mod-head'),
          append(el('div', 'row'), el('strong', '', `回源节点 #${idx + 1}`), badge(parts.scheme.toUpperCase(), parts.scheme === 'https' ? 'good' : 'info'), item.backup ? badge('备用', 'warn') : badge('主节点', '')),
          delBtn
        ),
        append(el('div', 'form-grid'), schemeSel.wrap, addrInp.wrap, weightInp.wrap, hostInp.wrap, mfInp.wrap, ftInp.wrap),
        append(el('div', 'row'), enabledCk.wrap, backupCk.wrap)
      );
      poolWrap.append(card);
    });
  };
  renderPool();

  const addNodeBtn = button('+ 添加 HTTP/HTTPS 回源节点', () => {
    const hasHttps = upstreamItems.some(x => /^https:\/\//i.test(x.url));
    upstreamItems.push({
      url: hasHttps ? `http://127.0.0.1:${8080 + upstreamItems.length}` : `https://127.0.0.1:${8443 + upstreamItems.length - 1}`,
      weight: 1,
      host: '',
      backup: false,
      max_fails: 3,
      fail_timeout_sec: 30,
      enabled: true,
    });
    renderPool();
  }, 'sm primary');
  const poolPanel = panel('多端口多回源地址池（支持 HTTP 与 HTTPS 共存 + 负载均衡）', '同一站点可混合配置多个 HTTP/HTTPS 与不同端口源站，按权重负载均衡并支持被动熔断故障转移。', append(el('div', 'panel-body stack'), poolWrap), addNodeBtn);

  const forceHttps = checkbox('强制 HTTP 跳转 HTTPS（关闭即 HTTP 与 HTTPS 共存访问）', !!s.force_https, '默认关闭，支持客户端同时通过 HTTP 与 HTTPS 访问同一业务站点。');
  const insecure = checkbox('跳过源站 TLS 证书校验', s.ssl?.backend_tls_insecure, '当 HTTPS 回源使用内网自签证书时可启用。');
  const hotlinkEnabled = checkbox('启用资源防盗链', s.hotlink?.enabled, '仅检查配置范围内的 GET / HEAD 请求；融合路径还需在融合策略中开启「CMS 业务加固」。');
  const allowEmptyReferer = checkbox('允许空 Referer', s.hotlink?.allow_empty_referer, '允许未发送 Referer 的直接访问；关闭后，范围内缺少 Referer 的请求会被此策略拒绝。');
  hotlinkEnabled.input.setAttribute('aria-label', '启用资源防盗链'); allowEmptyReferer.input.setAttribute('aria-label', '允许空 Referer');
  const hotlinkPaths = field('防盗链路径 glob', list(s.hotlink?.path_globs).join('\n'), { multiline: true, mono: true, placeholder: '/images/*\n/assets/*.png', hint: '每行一条 URL 路径模式，以 / 开头，使用 Go path.Match 语法；* 不跨越 /，例如 /images/* 不匹配 /images/sub/a.png。启用时需 1–64 条。' });
  const hotlinkOrigins = field('允许的来源 origin', list(s.hotlink?.allowed_origins).join('\n'), { multiline: true, mono: true, placeholder: 'https://www.example.com\nhttps://media.example.com:8443', hint: '每行一个精确 http(s) origin，按协议、主机和端口匹配；默认端口按服务端规则归一化。不填路径、查询串、凭据或通配子域名，本站来源也需显式填写。启用时需 1–64 条。' });
  const hotlink = panel('资源防盗链', 'Referer 只是可缺失、可伪造的浏览器来源提示，不能作为身份认证或资源访问授权。', append(el('div', 'panel-body stack'), hotlinkEnabled.wrap, allowEmptyReferer.wrap, append(el('div', 'form-grid'), hotlinkPaths.wrap, hotlinkOrigins.wrap), el('p', 'help', '关闭后保留路径与来源设置；保存时仍由服务端校验。实际阻断受防护模式、运行模式与适用白名单影响。')));
  const responsePages = responsePagesEditor(s.response_pages, ctx);
  const save = submitButton(id ? '保存站点' : '创建站点'); const status = el('span', 'save-status', '保存后将重新读取服务端配置。');
  append(form, grid, poolPanel, append(el('div', 'form-actions'), forceHttps.wrap, insecure.wrap), hotlink, responsePages.wrap, append(el('div', 'form-actions'), status, save));
  const dialog = showDialog(id ? '编辑站点' : '添加业务站点', form);
  if (id) form.append(button('管理防篡改基线', () => { dialog.close(); ctx.navigate('tamper', { site: id }); }));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!responsePages.validate(form) || !form.reportValidity()) return;
    const normalizedUpstreams = upstreamItems.map(u => ({
      url: String(u.url || '').trim(),
      weight: Math.max(1, Math.min(1000, Number(u.weight) || 1)),
      host: String(u.host || '').trim(),
      backup: !!u.backup,
      max_fails: Math.max(1, Number(u.max_fails) || 3),
      fail_timeout_sec: Math.max(1, Number(u.fail_timeout_sec) || 30),
      enabled: u.enabled !== false,
    })).filter(u => u.url);
    if (!normalizedUpstreams.length || normalizedUpstreams.some(u => !/^https?:\/\/[^/\s]+/i.test(u.url))) {
      formFeedback(form, new Error('请至少配置 1 个合法的 http:// 或 https:// 回源地址（含主机与端口）。'));
      return;
    }
    if (!normalizedUpstreams.some(u => u.enabled)) {
      formFeedback(form, new Error('至少需要保留 1 个启用状态（参与负载调度）的回源节点。'));
      return;
    }
    const primaryUp = (normalizedUpstreams.find(u => u.enabled) || normalizedUpstreams[0]).url;
    const uHost = controls.upstream_host.input.value.trim();
    const uHostMode = controls.upstream_host_mode.input.value;
    if (uHostMode === 'custom' && !uHost) {
      formFeedback(form, new Error('选择「自定义回源 Host」时必须填写自定义回源 Host 值。'));
      return;
    }
    if (!await confirmAction(id ? '保存站点配置' : '创建站点', `此次变更将立即启用 ${normalizedUpstreams.length} 个回源节点及负载均衡策略，确认保存？`)) return;
    await busy(save, async () => {
      try {
        const payload = {
          ...s,
          id: controls.id.input.value.trim(),
          name: controls.name.input.value.trim(),
          domains: lines(controls.domains.input.value),
          upstream: primaryUp,
          upstreams: normalizedUpstreams,
          upstream_host: uHost,
          upstream_host_mode: uHostMode,
          load_balance: controls.load_balance.input.value,
          force_https: forceHttps.input.checked,
          mode: controls.mode.input.value,
          run_mode: controls.run_mode.input.value,
          tags: lines(controls.tags.input.value),
          whitelist: lines(controls.whitelist.input.value),
          ssl: { ...s.ssl, cert_file: controls.cert.input.value.trim(), key_file: controls.key.input.value.trim(), backend_tls_insecure: insecure.input.checked },
          hotlink: { ...s.hotlink, enabled: hotlinkEnabled.input.checked, path_globs: lines(hotlinkPaths.input.value), allowed_origins: lines(hotlinkOrigins.input.value), allow_empty_referer: allowEmptyReferer.input.checked },
        };
        payload.response_pages = responsePages.value();
        delete payload.enable; delete payload.fusion_enabled;
        await api(id ? sitePath(id) : '/api/v1/sites', { method: id ? 'PUT' : 'POST', body: payload });
        await api(sitePath(payload.id)); dialog.close(); ctx.toast('站点多源站与负载均衡配置已实时生效。'); await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });
}

const responsePageFields = [
  ['brand_name', '品牌名称', 80, 'FBI-WAF'], ['accent_color', '品牌强调色（翡翠绿 #00B578）', 7, '#00B578'],
  ['support_url', '帮助链接', 2048, 'https://support.example.com'], ['support_text', '帮助链接文字', 120, '联系网站管理员'],
  ['footer_text', '页脚文案', 240, '由 FBI-WAF 守护每一次连接'],
  ['block_title', '拦截页标题', 120, '当前访问已被安全防护拦截'], ['block_message', '拦截页说明', 1000, '您的请求触发了网站安全防护规则，已被安全网关拦截。如确认属正常访问，请联系网站管理员。'],
  ['error_title', '错误页标题', 120, '源站暂时无法响应'], ['error_message', '错误页说明', 1000, '安全网关未能获取源站的有效响应，或已触发出站安全熔断。请稍后重试。'],
  ['challenge_title', '验证页标题', 120, '正在进行人机安全验证'], ['challenge_message', '验证页说明', 1000, '为保障网站与访客安全，系统正在自动核验您的浏览器环境，验证通过后将自动继续访问。'],
];
const responseHTMLFields = [['block_html', '拦截页自定义 HTML（留空使用内置默认页）'], ['error_html', '错误页自定义 HTML（留空使用内置默认页）'], ['challenge_html', '人机验证页自定义 HTML（留空使用内置默认页）']];
const byteLength = value => new TextEncoder().encode(value).length;

function responsePagesEditor(initial, ctx, global = false) {
  const source = field(global ? '全局响应页来源' : '站点响应页来源', initial == null ? (global ? 'builtin' : 'inherit') : Object.keys(initial).length ? 'custom' : 'builtin', {
    choices: [...(!global ? [['inherit', '继承全局设置']] : []), ['builtin', '使用内置默认响应页'], ['custom', global ? '自定义全局拦截页' : '自定义此站点拦截页']],
    hint: global ? '内置默认采用现代安全卡片动效与自适应明暗主题；全局默认适用于选择「继承全局设置」的站点。' : '自定义整体覆盖全局设置；留空字段使用系统内置默认值。',
  });
  const controls = {}; const grid = el('div', 'form-grid');
  for (const [key, label, limit, placeholder] of responsePageFields) {
    const f = field(label, initial?.[key] || '', { placeholder, multiline: key.endsWith('_message'), full: key === 'footer_text', hint: `留空使用内置值；最多 ${limit}${key === 'support_url' ? ' 字节' : ' 个字符'}。` });
    if (key === 'accent_color') {
      const swatches = el('div', 'color-presets');
      [['#00B578', '翡翠绿'], ['#087F68', '深翠绿'], ['#2563EB', '科技蓝'], ['#DC2626', '警示红'], ['#7C3AED', '极光紫']].forEach(([hex, name]) => {
        const b = button(name, () => { f.input.value = hex; f.input.dispatchEvent(new Event('input')); }, 'sm');
        b.title = hex;
        swatches.append(b);
      });
      f.wrap.append(swatches);
    }
    controls[key] = f; grid.append(f.wrap);
  }
  const advanced = append(el('details', 'response-advanced'), el('summary', '', '高级：完全自定义 HTML 模板（支持一键载入默认模板二次修改）'), el('p', 'help', '不填写则自动使用系统内置响应页。每个模板最多 64 KiB（UTF-8）；自定义脚本不会运行。人机验证模板必须恰好包含一次 {{challenge}}，验证组件由系统注入，不能用脚本替代安全验证。'));
  advanced.append(el('p', 'help mono', '可用占位符：{{brand_name}}、{{title}}、{{message}}、{{status}}、{{trace_id}}、{{support_url}}、{{support_text}}、{{footer_text}}、{{accent_color}}、{{challenge}}。'));
  const loaderRow = el('div', 'actions');
  const loadStarter = async (fieldKey, btnNode) => {
    await busy(btnNode, async () => {
      try {
        const res = await api('/api/v1/response-pages/preview');
        const tpl = res?.starters?.[fieldKey];
        if (tpl && controls[fieldKey]) {
          controls[fieldKey].input.value = tpl;
          controls[fieldKey].input.dispatchEvent(new Event('input'));
          ctx.toast('已载入内置 HTML 模板，可直接修改并点击「查看实时效果预览」。');
        }
      } catch (e) { ctx.toast(`模板载入失败：${e.message}`, 'error'); }
    });
  };
  loaderRow.append(
    button('载入拦截页模板', ev => loadStarter('block_html', ev.currentTarget), 'sm'),
    button('载入错误页模板', ev => loadStarter('error_html', ev.currentTarget), 'sm'),
    button('载入人机验证模板', ev => loadStarter('challenge_html', ev.currentTarget), 'sm')
  );
  advanced.append(loaderRow);
  for (const [key, label] of responseHTMLFields) { const f = field(label, initial?.[key] || '', { multiline: true, rows: 8, mono: true, autocomplete: 'off', hint: '仅保存为模板源代码；保存后可随时清空恢复内置默认页。' }); controls[key] = f; advanced.append(f.wrap); }
  const custom = append(el('div', 'stack'), grid, advanced);
  const update = () => { custom.hidden = source.input.value !== 'custom'; Object.values(controls).forEach(f => { f.input.disabled = custom.hidden; }); };
  source.input.addEventListener('change', update); update();
  const value = () => {
    if (source.input.value === 'inherit') return null;
    if (source.input.value === 'builtin') return {};
    // Preserve any future string fields when an existing custom object is edited.
    const result = { ...initial }; for (const [key, f] of Object.entries(controls)) { if (f.input.value) result[key] = f.input.value; else delete result[key]; }
    return result;
  };
  function validate(form) {
    const errors = [];
    for (const [key, f] of Object.entries(controls)) {
      let error = '';
      if (source.input.value === 'custom') {
        const v = f.input.value; const limit = responsePageFields.find(item => item[0] === key)?.[2];
        if (limit && (key === 'support_url' ? byteLength(v) : Array.from(v).length) > limit) error = `超过 ${limit}${key === 'support_url' ? ' 字节' : ' 个字符'}限制。`;
        if (key === 'accent_color' && v && !/^#[0-9a-fA-F]{6}$/.test(v)) error = '请输入 #RRGGBB 格式，例如 #176b54。';
        if (key === 'support_url' && v) { try { const u = new URL(v); if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password) throw new Error(); } catch { error = '请输入不含用户名或密码的完整 http(s) 帮助链接。'; } }
        if (key.endsWith('_html') && byteLength(v) > 65536) error = 'HTML 超过 64 KiB（UTF-8）限制。';
        if (key === 'challenge_html' && v && v.split('{{challenge}}').length !== 2) error = '人机验证页 HTML 必须恰好包含一次 {{challenge}}。';
      }
      f.input.setCustomValidity(error); f.wrap.querySelector('.field-error')?.remove();
      if (error) { const note = el('small', 'field-error', error); note.id = `${f.input.id}-error`; f.wrap.append(note); f.input.setAttribute('aria-invalid', 'true'); f.input.setAttribute('aria-errormessage', note.id); errors.push(f); }
      else { f.input.removeAttribute('aria-invalid'); f.input.removeAttribute('aria-errormessage'); }
    }
    if (source.input.value === 'custom' && !Object.keys(value()).length) errors.push({ input: source.input, wrap: source.wrap });
    if (!errors.length) return true;
    for (const f of errors) if (f.input.closest('details')) f.input.closest('details').open = true;
    formFeedback(form, new Error('请修正响应页字段；自定义至少填写一项，否则请选择「使用内置默认」。'));
    const links = el('div', 'validation-links'); for (const f of errors) { const a = el('a', '', f.wrap.querySelector('label').textContent); a.href = `#${f.input.id}`; a.addEventListener('click', event => { event.preventDefault(); f.input.focus(); }); links.append(a); } form.querySelector('.form-feedback').append(links);
    return false;
  }
  for (const f of Object.values(controls)) f.input.addEventListener('input', () => { f.input.setCustomValidity(''); });
  const preview = button('查看实时效果预览', async event => {
    await busy(event.currentTarget, async () => {
      try {
        const draft = value();
        const res = await api('/api/v1/response-pages/preview', { method: 'POST', body: { config: draft } });
        if (!ctx.active()) return;
        const content = el('div', 'stack');
        content.append(notice('以下为后端实时渲染的真实隔离沙箱预览（sandbox="" 零脚本执行），涵盖内置安全页与你的全部自定义字段 / HTML 模板。', 'success'));
        const tabs = el('div', 'sl-seg-group');
        const frame = el('iframe', 'response-preview');
        frame.setAttribute('sandbox', '');
        frame.referrerPolicy = 'no-referrer';
        const kinds = [['block', '403 拦截页'], ['challenge', '429 人机验证页'], ['error', '502 错误页']];
        let activeKind = 'block';
        const renderTab = () => {
          tabs.replaceChildren();
          kinds.forEach(([k, lbl]) => {
            const b = el('button', `sl-seg-btn${activeKind === k ? ' active' : ''}`, lbl);
            b.type = 'button';
            b.addEventListener('click', () => { activeKind = k; renderTab(); });
            tabs.append(b);
          });
          frame.title = `${kinds.find(x => x[0] === activeKind)?.[1] || ''} 预览`;
          if (res?.preview_token) {
            frame.src = `/console-preview/${encodeURIComponent(res.preview_token)}/${activeKind}`;
          } else {
            frame.srcdoc = res?.[activeKind] || '';
          }
        };
        renderTab();
        content.append(tabs, frame);
        showDialog('拦截 / 验证 / 错误页实时效果预览', content, 'preview-modal');
      } catch (error) { ctx.toast(`预览渲染失败：${error.message}`, 'error'); }
    });
  }, 'primary');
  return { wrap: panel(global ? '全局响应页品牌' : '站点响应页', '拦截页 · 错误页 · 人机验证页', append(el('div', 'panel-body stack'), source.wrap, custom, append(el('div', 'actions'), preview, !global ? button('管理全局默认', () => { document.querySelectorAll('dialog.modal').forEach(dialog => dialog.close()); ctx.navigate('settings'); }) : null))), value, validate };
}

async function settings(target, ctx) {
  const pages = await ctx.get('/api/v1/response-pages'); if (!ctx.active()) return;
  const editor = responsePagesEditor(pages, ctx, true); const form = el('form', 'stack'); const save = submitButton('保存全局响应页');
  append(form, notice('影响所有继承全局设置的站点。选择内置默认可恢复 FBI-WAF 品牌与产品默认文案。'), editor.wrap, append(el('div', 'form-actions'), save));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!editor.validate(form) || !form.reportValidity()) return;
    const pages = editor.value();
    if (!await confirmAction('保存全局响应页', '确认更新全局响应页品牌？所有继承全局设置的站点会立即采用此配置。')) return;
    await busy(save, async () => {
      try {
        await api('/api/v1/response-pages', { method: 'PUT', body: pages });
        await api('/api/v1/response-pages'); ctx.toast('全局响应页已保存并重新读取。'); await ctx.reload();
      } catch (error) { formFeedback(form, error); }
    });
  }); target.replaceChildren(form);
}

async function tamper(target, ctx) {
  const result = await ctx.get('/api/v1/sites'); if (!ctx.active()) return;
  const available = list(result.sites);
  if (!available.length) { target.replaceChildren(empty('请先添加站点', '基线按稳定站点 ID 管理。')); return; }
  const requested = ctx.params.get('site');
  const selected = requested || available[0].id;
  const pick = field('防篡改站点', selected, { choices: available.map(s => [s.id, `${s.name || s.id} · ${s.id}`]) });
  pick.input.addEventListener('change', () => ctx.navigate('tamper', { site: pick.input.value }));
  const rawLimit = ctx.params.get('limit') || '100';
  const limit = field('基线读取上限', rawLimit, { type: 'number', min: 1, max: 1000, step: 1, required: true });
  const filter = append(el('form', 'toolbar'), pick.wrap, limit.wrap, submitButton('读取基线'));
  filter.addEventListener('submit', event => { event.preventDefault(); if (filter.reportValidity()) ctx.navigate('tamper', { site: pick.input.value, limit: limit.input.value }); });
  const body = el('div', 'stack');
  target.replaceChildren(append(el('div', 'stack'), filter, notice('仅人工批准经过核对的可信内容。不会抓取 URL 或恢复源站文件；正文只用于本次提交，不保存在浏览器存储中。'), body));
  let status;
  try { status = await ctx.get(`${sitePath(selected)}/tamper/baselines?limit=${encodeURIComponent(rawLimit)}`); }
  catch (error) { if (!ctx.active()) return false; if (error.status === 401) throw error; const n = notice(`基线读取失败${error.status === 503 ? '：防篡改运行时或基线不可用' : ''}。${error.message}`, 'error'); n.setAttribute('role', 'alert'); body.replaceChildren(n); return false; }
  if (!ctx.active()) return;
  const rows = list(status.items).map(row => [el('span', 'mono', row.path), el('span', 'mono', row.sha256)]);
  const approve = button('人工批准基线', () => approveTamper(selected, ctx, () => tamper(target, ctx)), 'primary');
  approve.disabled = status.enabled !== true || status.available !== true;
  body.replaceChildren(panel('基线状态', `站点 ID：${status.site_id}`, append(el('div', 'panel-body stack'), definition([
    ['防篡改', status.enabled ? '已启用' : '未启用（disabled）'], ['基线可用性', status.available ? '可用' : '不可用（unavailable）'], ['基线总数', number(status.total)], ['本次显示', `${rows.length} 条${status.truncated ? ' · 已截断，请提高读取上限（最多 1000）' : ' · 完整列表'}`],
  ]), !status.enabled ? notice('此站点未启用防篡改，不能批准基线。', 'warning') : !status.available ? notice('基线不可用，不能批准。请检查服务端加载状态。', 'error') : null), approve), panel('已批准路径与 SHA-256', '只读取元数据，不返回基线正文；按路径排序', table(['请求路径', 'SHA-256'], rows, '尚无已批准基线')));
  return true;
}

function approveTamper(site, ctx, refresh) {
  const form = el('form', 'stack');
  const path = field('请求路径', '', { required: true, maxLength: 4096, placeholder: '/index.html', hint: '必须以 / 开始，不含查询串、控制字符、反斜线或 . / .. 路径段。' });
  const content = field('可信发布正文', '', { multiline: true, rows: 10, mono: true, autocomplete: 'off', hint: '粘贴经过人工核对的 UTF-8 正文，允许明确批准空正文；不会自动读取 URL。' });
  const save = submitButton('核对并批准'); let submitting = false;
  append(form, notice('批准会替换此路径的可信 SHA-256，并立即影响后续响应检查。请独立核对发布来源与完整正文。', 'warning'), path.wrap, content.wrap, append(el('div', 'form-actions'), save));
  const dialog = showDialog('人工批准防篡改基线', form);
  dialog.addEventListener('close', () => { content.input.value = ''; }, { once: true });
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (submitting || !form.reportValidity()) return;
    const payload = { path: path.input.value, content: content.input.value };
    if (!payload.path.startsWith('/') || /[\\\u0000-\u001f\u007f?#]/.test(payload.path) || payload.path.split('/').some(part => part === '.' || part === '..') || new TextEncoder().encode(payload.path).length > 4096) { formFeedback(form, new Error('请填写有效请求路径，不包含查询串、控制字符、反斜线或点路径段。')); return; }
    if (new TextEncoder().encode(JSON.stringify(payload)).length > 1048576) { formFeedback(form, new Error('JSON 请求体超过 1 MiB，请缩小正文。')); return; }
    submitting = true;
    try {
      if (!await confirmAction('批准可信发布内容', `确认已人工核对站点「${site}」路径「${payload.path}」的完整正文？${payload.content === '' ? '本次将明确批准空正文。' : ''}批准将立即替换该路径的可信哈希。`)) return;
      if (!dialog.isConnected || !ctx.active()) return;
      await busy(save, async () => {
        try {
          const response = await api(`${sitePath(site)}/tamper/baselines`, { method: 'POST', body: payload });
          if (response.saved !== true) throw new Error('服务端未确认 saved:true，请重新读取基线核对。');
        } catch (error) { formFeedback(form, new Error(`基线批准失败：${error.message}`)); return; }
        content.input.value = ''; dialog.close();
        if (!ctx.active()) return;
        try {
          const refreshed = await refresh();
          if (ctx.active()) ctx.toast(refreshed ? '基线已批准，已重新读取服务端元数据。' : '基线已批准保存，但元数据刷新失败。请点击刷新数据核对，勿重复批准。', refreshed ? 'success' : 'error');
        } catch (error) { if (ctx.active()) ctx.toast(`基线已批准保存，但元数据刷新失败：${error.message}。请刷新核对，勿重复批准。`, 'error'); }
      });
    } finally { payload.content = ''; submitting = false; }
  });
}

const modules = [
  ['enable_semantic', '本地语义启发式', '当前使用本地启发式检测；预算档位保留统一策略接口。'],
  ['enable_rule_engine', '兼容规则引擎', 'SecRule / CRS 子集、协议校验与虚拟补丁规则。'],
  ['enable_cms_harden', 'CMS 业务加固', '业务入口加固与恶意上传识别。'],
  ['enable_bot_cc', 'BOT / CC 防护', '基于请求频率、IP / UA 与已实现的行为特征。'],
  ['enable_response_detect', '响应安全检测', '响应侧检测与敏感数据识别。'],
  ['enable_rasp', 'RASP 运行时防护', '异步接收已部署探针的运行时证据。'],
  ['enable_hips', 'HIPS 主机行为', '异步接收 Web 进程相关行为证据。'],
];
async function policy(target, ctx) {
  const result = await ctx.get('/api/v1/sites'); if (!ctx.active()) return;
  const available = list(result.sites);
  if (!available.length) { target.replaceChildren(empty('请先添加站点', '融合安全策略通过站点下发。')); return; }
  const selected = available.some(s => s.id === ctx.params.get('site')) ? ctx.params.get('site') : available[0].id;
  const [p, site] = await Promise.all([ctx.get(`${sitePath(selected)}/policy`), ctx.get(sitePath(selected))]); if (!ctx.active()) return;
  const pick = field('当前策略站点', selected, { choices: available.map(s => [s.id, `${s.name || s.id} · ${s.id}`]) });
  pick.input.addEventListener('change', () => ctx.navigate('policy', { site: pick.input.value }));
  const form = el('form', 'stack'); const flags = {};
  const flagBody = el('div', 'panel-body'); for (const [key, label, hint] of modules) { flags[key] = toggle(label, hint, p[key]); flagBody.append(flags[key].wrap); }
  const budget = field('语义预算档位', p.semantic_mode, { choices: [['low', 'low · 轻量档'], ['standard', 'standard · 标准档'], ['high', 'high · 高预算档']], hint: '当前为本地启发式检测，档位字段不代表已接入 AI 推理模型。' });
  const mode = field('业务运行模式', site.run_mode || 'reverse_proxy', { choices: runChoices });
  const observe = checkbox('仅观察 observe_only', p.observe_only, '开启后将融合 BLOCK 降为 OBSERVE，继续记录证据。');
  const d3 = checkbox('低置信规则降级观察', p.observe_low_confidence_rules, '启用 D3：只有低置信规则证据时，避免错误阻断。');
  const thresholds = {
    block_threshold: field('融合阻断阈值', p.block_threshold, { type: 'number', required: true, min: 0.01, max: 100, step: 0.01, hint: '规范默认 0.75；原始加权分数，不做归一化，允许至 100。' }),
    observe_threshold: field('融合观察阈值', p.observe_threshold, { type: 'number', required: true, min: 0.01, max: 100, step: 0.01, hint: '规范默认 0.40，不能高于阻断阈值' }),
    single_block_cut: field('单模块高危直断阈值', p.single_block_cut, { type: 'number', required: true, min: 0.01, max: 1, step: 0.01, hint: '规范默认 0.90' }),
    auto_ban_ttl_sec: field('自动封禁时长 / 秒', p.auto_ban_ttl_sec, { type: 'number', required: true, min: 0, max: 2592000, step: 1, hint: '规范默认 300；0 表示不自动封禁' }),
    low_confidence_cut: field('低置信度边界', p.low_confidence_cut, { type: 'number', required: true, min: 0, max: 1, step: 0.01, hint: '低置信规则降级开启时使用' }),
  };
  const thresholdGrid = el('div', 'form-grid'); Object.values(thresholds).forEach(f => thresholdGrid.append(f.wrap));
  const weights = {}; const weightGrid = el('div', 'form-grid');
  for (const [key, label, recommended] of [['3', '语义引擎', '0.40'], ['2', '规则引擎', '0.25'], ['5', 'BOT / CC', '0.20'], ['4', 'CMS 加固', '0.15']]) {
    weights[key] = field(`${label}权重`, p.module_weight_map?.[key], { type: 'number', required: true, min: 0, max: 100, step: 0.01, hint: `规范默认 ${recommended}` }); weightGrid.append(weights[key].wrap);
  }
  const ips = field('策略 IP 白名单', list(p.global_whitelist_ip).join('\n'), { multiline: true, hint: '每行一个 IP / CIDR；命中即放行。' });
  const paths = field('站点路径白名单', list(p.site_whitelist_path).join('\n'), { multiline: true, hint: '精确路径匹配，每行一条，以 / 开头，不含查询参数。' });
  const feedback = el('div'); const save = submitButton('保存融合策略');
  append(form, feedback, !site.fusion_enabled && !site.fusion ? notice('当前站点使用兼容检测路径，以下为尚未启用的默认融合策略。保存本页后将启用统一融合检测。', 'warning') : null, notice('运行模式与融合策略将在同一次站点配置写入中保存。旁路镜像接收复制请求分析后返回 204，不回源。'), panel('策略范围', `当前快照版本：${p.version || '服务端未提供'}`, append(el('div', 'panel-body form-grid'), pick.wrap, mode.wrap, budget.wrap, append(el('div', 'field'), observe.wrap, d3.wrap))), append(el('div', 'grid'), panel('检测模块', '开关决定参与检测与证据融合的模块', flagBody), append(el('div', 'stack'), panel('裁决阈值', 'S = Σ（模块权重 × 模块置信度）', append(el('div', 'panel-body'), thresholdGrid)), panel('模块融合权重', '数字来源键与服务端协议一致，额外权重将保留', append(el('div', 'panel-body'), weightGrid)))), panel('白名单', '配置立即生效，适用范围请仔细核对', append(el('div', 'panel-body form-grid'), ips.wrap, paths.wrap)), append(el('div', 'form-actions'), el('span', 'save-status', '保存后将从服务端重新读取策略。'), save));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!form.reportValidity()) return;
    const next = { ...p, module_weight_map: { ...p.module_weight_map } };
    Object.entries(flags).forEach(([k, f]) => { next[k] = f.input.checked; }); Object.entries(thresholds).forEach(([k, f]) => { next[k] = Number(f.input.value); }); Object.entries(weights).forEach(([k, f]) => { next.module_weight_map[k] = Number(f.input.value); });
    next.semantic_mode = budget.input.value; next.observe_only = observe.input.checked; next.observe_low_confidence_rules = d3.input.checked; next.global_whitelist_ip = lines(ips.input.value); next.site_whitelist_path = lines(paths.input.value);
    if (next.observe_threshold > next.block_threshold) { formFeedback(form, new Error('融合观察阈值不能高于阻断阈值。')); return; }
    if (!await confirmAction('更新融合策略', `确认更新站点「${selected}」的运行模式、模块开关、阈值与白名单？变更将立即影响新的业务请求。`)) return;
    await busy(save, async () => {
      try {
        const currentSite = await api(sitePath(selected));
        const payload = { ...currentSite, run_mode: mode.input.value, fusion: next }; delete payload.enable; delete payload.fusion_enabled;
        await api(sitePath(selected), { method: 'PUT', body: payload });
        await api(`${sitePath(selected)}/policy`); ctx.toast('融合策略已保存并重新读取。'); await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });
  target.replaceChildren(form);
}

async function alerts(target, ctx) {
  const query = new URLSearchParams(); query.set('limit', '200');
  for (const name of ['trace_id', 'site_id']) if (ctx.params.get(name)) query.set(name, ctx.params.get(name));
  const result = await ctx.get(`/api/v1/alerts?${query}`); if (!ctx.active()) return;
  const filter = el('form', 'toolbar');
  const trace = field('Trace ID', ctx.params.get('trace_id'), { placeholder: '精确 trace_id' });
  const site = field('站点 ID', ctx.params.get('site_id'), { placeholder: '站点 ID' });
  const search = submitButton('查询告警'); append(filter, trace.wrap, site.wrap, search);
  filter.addEventListener('submit', e => { e.preventDefault(); ctx.navigate('alerts', { trace_id: trace.input.value.trim(), site_id: site.input.value.trim() }); });
  const rows = list(result.alerts).map(a => [append(el('div'), el('span', 'mono', a.trace_id), el('div', 'sub', date(a.updated_at || a.created_at))), append(el('div'), el('span', '', a.site_id), el('div', 'sub mono', a.client_ip || '未提供 IP')), verdictBadge(a.verdict), riskBadge(a.risk_level), number(a.score, 3), `${list(a.evidences).length} 条 / ${number(a.count)} 次`, a.false_positive ? badge('已标记误报', 'info') : a.status === 'resolved' ? badge('已处理', 'good') : badge('待研判', 'warn'), button('查看证据', () => alertDetail(a, ctx), 'sm')]);
  target.replaceChildren(append(el('div', 'stack'), notice(`告警存储：${result.storage || '服务端有界内存'}。仅展示接口返回的数据；内存告警可随进程重启清空，审计持久化能力以系统配置为准。`), panel('告警研判工作台', '查询结果最多展示 200 条', append(el('div'), filter, table(['TRACE / 时间', '站点 / 来源', '裁决', '风险', '融合分', '证据 / 聚合', '处置状态', '操作'], rows, '没有匹配的融合告警'), el('div', 'table-foot', `当前返回 ${rows.length} 条主告警`)), button('样本与反馈', () => ctx.navigate('samples', { site_id: ctx.params.get('site_id') }), '', 'arrow'))));
}
function alertDetail(a, ctx) {
  const body = el('div', 'stack'); const evidence = el('div');
  for (const e of list(a.evidences)) evidence.append(append(el('article', 'evidence'), append(el('h3'), el('span', '', sourceNames[e.source] || e.source || '未知模块'), badge(e.attack_type || '未分类', 'info'), badge(`置信度 ${number(e.confidence, 3)}`)), el('p', '', e.reason || '服务端未提供原因'), e.payload_snippet ? el('pre', '', e.payload_snippet) : null, e.extra ? jsonDetails(e.extra, '证据扩展字段') : null));
  if (!list(a.evidences).length) evidence.append(empty('没有附加检测证据', '白名单或直接裁决可能没有模块证据。以服务端裁决原因为准。'));
  const note = field('研判备注', a.note || '', { multiline: true, maxLength: 1000, hint: '误报操作会标记当前主告警；样本回流和临时放行结果以服务端响应为准。' });
  const feedback = el('div'); const actions = el('div', 'actions');
  const dialog = showDialog('融合裁决 · 证据链', body);
  async function mark(status, event) {
    const actionButton = event.currentTarget;
    if (!await confirmAction(status === 'false_positive' ? '标记为误报' : '标记为已处理', status === 'false_positive' ? '确认这是一条正常业务误报？服务端在完整原请求仍可用时归档 benign/train 样本并创建精确请求临时放行（默认 7 天）；不会泛化放行其他请求，也不会自动训练。请求已淘汰或不完整时会拒绝操作。' : '确认已完成此告警的调查处置？')) return;
    let saved = false;
    await busy(actionButton, async () => {
      try { const response = await api(`/api/v1/alerts/${encodeURIComponent(a.id)}`, { method: 'PUT', body: { status, note: note.input.value.trim() } }); saved = true; feedback.replaceChildren(notice('服务端已保存处置结果。', 'success'), feedbackStatus(response.feedback), jsonDetails(response, '查看处置响应')); ctx.toast('告警处置已保存；样本回流不代表模型已训练。'); await ctx.reload(); }
      catch (e) { const message = notice(e.message, 'error'); message.setAttribute('role', 'alert'); feedback.replaceChildren(message); }
    });
    if (saved) actions.querySelectorAll('button').forEach(b => { b.disabled = true; });
  }
  append(actions, button('标记已处理', e => mark('resolved', e), '', 'check'), button('标记误报', e => mark('false_positive', e), 'danger'));
  if (!a.id) actions.querySelectorAll('button').forEach(b => { b.disabled = true; });
  append(body, definition([['Trace ID', el('code', '', a.trace_id)], ['告警 ID', a.id], ['站点 / 来源', `${a.site_id || '—'} / ${a.client_ip || '—'}`], ['最终裁决', verdictBadge(a.verdict)], ['风险等级', riskBadge(a.risk_level)], ['融合得分', number(a.score, 4)], ['裁决原因', a.block_reason], ['封禁时长', `${number(a.block_ttl_sec)} 秒`], ['首次 / 更新', `${date(a.created_at)} / ${date(a.updated_at)}`]]), el('h3', '', '模块证据链'), evidence, list(a.diagnostics).length ? notice(a.diagnostics.join('；'), 'warning') : null, note.wrap, feedback, actions, jsonDetails(a));
  return dialog;
}

function feedbackStatus(value) {
  if (!value || typeof value !== 'object') return notice('服务端未返回反馈存储状态，无法确认归档健康、容量与持久性。', 'warning');
  const yesNo = (flag, yes, no) => flag === true ? yes : flag === false ? no : '未报告';
  const body = append(el('div', 'stack'), definition([
    ['归档方式', yesNo(value.persistent, '磁盘归档（可恢复）', '仅内存（重启丢失）')],
    ['归档健康', yesNo(value.healthy, '健康', '异常，拒绝新标注')],
    ['样本 / 容量', `${number(value.samples)} / ${number(value.capacity)}`],
    ['断电持久性', yesNo(value.power_loss_durable, '服务端确认', '未承诺断电持久性')],
    ['目录同步', yesNo(value.directory_sync_failed, '同步失败，提交后断电持久性不确定', '未报告同步失败')],
    ['模型训练', value.training_executed === false ? '未执行训练' : '未返回“未训练”确认，请核对原始响应'],
  ]));
  if (value.healthy === false) body.append(notice('反馈归档异常，请由管理员备份调查并修复；不要在运行中手工改写归档文件。', 'error'));
  if (value.persistent === false) body.append(notice('当前反馈仅保存在内存。部署 feedback_dir 并重启后才能启用可恢复归档。', 'warning'));
  if (value.directory_sync_failed === true) body.append(notice('服务端已提交标注，但目录同步失败；不能承诺断电后保留该提交。', 'warning'));
  if (typeof value.samples === 'number' && typeof value.capacity === 'number' && value.samples >= value.capacity) body.append(notice('反馈容量已满，新标注将被拒绝。导出不会自动清空样本；容量维护需安排停机窗口。', 'warning'));
  return body;
}

// Preserve native constraints while adding persistent, field-linked inline errors.
function sampleValidation(form, controls) {
  form.noValidate = true;
  function validate(control) {
    const { input, wrap } = control; const old = wrap.querySelector('.field-error'); old?.remove();
    input.removeAttribute('aria-invalid');
    const hint = wrap.querySelector('small');
    if (hint) input.setAttribute('aria-describedby', hint.id); else input.removeAttribute('aria-describedby');
    if (input.validity.valid) return true;
    const error = el('small', 'field-error', input.validationMessage); error.id = `${input.id}-error`;
    input.setAttribute('aria-invalid', 'true'); input.setAttribute('aria-describedby', `${hint ? hint.id + ' ' : ''}${error.id}`); wrap.append(error); return false;
  }
  Object.values(controls).forEach(control => control.input.addEventListener('blur', () => validate(control)));
  return () => {
    form.querySelector('.form-feedback')?.remove();
    const invalid = Object.values(controls).filter(control => !validate(control));
    if (!invalid.length) return true;
    formFeedback(form, new Error('请检查以下字段后重新提交。'));
    const summary = form.querySelector('.form-feedback');
    const links = el('div', 'validation-links');
    invalid.forEach(control => { const link = el('a', '', control.wrap.querySelector('label').textContent); link.href = `#${control.input.id}`; link.addEventListener('click', event => { event.preventDefault(); control.input.focus(); }); links.append(link); });
    summary.append(links); return false;
  };
}

async function samples(target, ctx) {
  const query = new URLSearchParams(); if (ctx.params.get('site_id')) query.set('site_id', ctx.params.get('site_id'));
  const result = await ctx.get(`/api/v1/samples${query.size ? '?' + query : ''}`); if (!ctx.active()) return;
  const filter = el('form', 'toolbar'); const site = field('筛选站点 ID', query.get('site_id'), { maxLength: 128 });
  append(filter, site.wrap, submitButton('查询样本')); filter.addEventListener('submit', event => { event.preventDefault(); ctx.navigate('samples', { site_id: site.input.value.trim() }); });
  const rows = list(result.samples).map(sample => [append(el('div'), el('span', 'mono', sample.id), el('div', 'sub', date(sample.created_at))), append(el('div'), el('span', '', sample.context?.site_id), el('div', 'sub mono', sample.context?.trace_id)), badge(sample.label || '未报告', sample.label === 'benign' ? 'good' : 'warn'), sample.split || '未报告', sample.attack_type || '—', sample.origin || '—', button('查看脱敏样本', () => showDialog('脱敏样本详情', append(el('div', 'stack'), notice('以下为服务端返回的脱敏归档。test 漏报在导出时映射为 regression，不进入训练。'), jsonDetails(sample, '展开样本原始字段'))), 'sm')]);
  const add = button('录入漏报', () => missedSample(ctx, query.get('site_id')), 'primary', 'plus');
  if (result.feedback?.healthy === false || (typeof result.feedback?.capacity === 'number' && result.feedback.samples >= result.feedback.capacity)) { add.disabled = true; add.title = '反馈归档异常或容量已满，暂不能录入新标注'; }
  target.replaceChildren(append(el('div', 'stack'), notice('反馈仅归档和导出数据，不执行模型训练或发布。漏报固定为 malicious/test；导出为 regression。仍需人工治理、独立评估集、训练和发布门禁。'), panel('反馈存储状态', '容量为全部站点总计，与下方站点筛选无关', append(el('div', 'panel-body'), feedbackStatus(result.feedback))), panel('脱敏样本库', `本次返回 ${rows.length} 条 · 原始请求敏感信息由服务端清理`, append(el('div'), filter, table(['样本 / 时间', '站点 / TRACE', '标签', '分区', '攻击类型', '来源', '操作'], rows, '没有匹配的反馈样本')), append(el('div', 'actions'), add, button('导出模型数据', () => exportSamples(ctx), '', 'arrow')))));
}

function missedSample(ctx, selectedSite) {
  const form = el('form', 'stack');
  const controls = {
    site: field('站点 ID', selectedSite || '', { required: true, maxLength: 128, hint: '必须是当前已配置的站点 ID。' }),
    trace: field('Trace ID', '', { required: true, maxLength: 128, hint: '填写可追溯的唯一请求或演练标识。' }),
    method: field('HTTP 方法', 'GET', { required: true, pattern: '[A-Z]{1,16}', maxLength: 16 }),
    uri: field('请求 URI', '', { required: true, maxLength: 16384, placeholder: '/search?q=...', full: true, multiline: true, hint: '保留攻击特征，先去除凭据、Cookie 和个人信息。此表不采集请求体或认证头。' }),
    attack: field('攻击类型', '', { required: true, maxLength: 128, placeholder: '例如 SQLI' }),
    origin: field('样本来源', '', { required: true, maxLength: 256, placeholder: '例如 controlled-exercise', hint: '如实描述业务反馈或受控演练来源。' }),
  };
  const valid = sampleValidation(form, controls); const save = submitButton('保存漏报样本');
  append(form, notice('保存后固定进入 malicious/test，导出时作为 regression。不会加入训练分区，也不会自动训练或创建放行规则。'), append(el('div', 'form-grid'), ...Object.values(controls).map(control => control.wrap)), append(el('div', 'form-actions'), save));
  const dialog = showDialog('录入漏报样本', form); let submitting = false;
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (submitting || !valid()) return;
    if (Object.values(controls).some(control => !control.input.value.trim())) { formFeedback(form, new Error('必填字段不能只包含空白。')); return; }
    submitting = true;
    try {
      if (!await confirmAction('保存漏报样本', '确认来源及请求内容已经核对并移除敏感信息？服务端将归档为恶意回归样本。')) return;
      await busy(save, async () => {
        try {
          const response = await api('/api/v1/samples', { method: 'POST', body: { context: { site_id: controls.site.input.value.trim(), trace_id: controls.trace.input.value.trim(), method: controls.method.input.value.trim(), uri: controls.uri.input.value.trim() }, attack_type: controls.attack.input.value.trim(), origin: controls.origin.input.value.trim() } });
          Object.values(controls).forEach(control => { control.input.disabled = true; });
          form.replaceChildren(notice('漏报样本已保存；未执行训练。', 'success'), feedbackStatus(response.feedback), jsonDetails(response.sample, '查看归档后的脱敏样本'), button('完成并刷新', async () => { dialog.close(); if (ctx.active()) await ctx.reload(); }));
        } catch (error) { formFeedback(form, error); }
      });
    } finally { submitting = false; }
  });
}

function exportSamples(ctx) {
  const form = el('form', 'stack'); const controls = {
    version: field('数据集版本', '', { required: true, maxLength: 128, placeholder: 'feedback-review-1' }),
    provenance: field('数据来源说明', '', { required: true, multiline: true, maxLength: 2048 }),
    license: field('使用许可', '', { required: true, maxLength: 2048, placeholder: '例如 internal-only' }),
    synthetic: field('是否包含合成 / 演练数据', '', { required: true, choices: [['', '请选择真实数据来源'], ['true', '是 · 包含合成或受控演练数据'], ['false', '否 · 仅真实业务数据']], hint: '必须显式选择，不得以“否”规避模型发布门禁。' }),
  };
  const valid = sampleValidation(form, controls); const save = submitButton('生成并下载 JSON'); const result = el('div', 'stack'); let submitting = false;
  append(form, notice('导出范围为全部站点的可导出标注，不受列表筛选影响。标签冲突或跨分区重复会被拒绝；未审样本不导出。导出不创造评估样本，也不代表模型可发布。', 'warning'), append(el('div', 'form-grid'), ...Object.values(controls).map(control => control.wrap)), result, append(el('div', 'form-actions'), save));
  const dialog = showDialog('导出模型数据', form); let downloadURL = '';
  dialog.addEventListener('close', () => { if (downloadURL) URL.revokeObjectURL(downloadURL); }, { once: true });
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (submitting || !valid()) return;
    if (['version', 'provenance', 'license'].some(key => !controls[key].input.value.trim())) { formFeedback(form, new Error('导出元数据不能只包含空白。')); return; }
    submitting = true;
    try {
      if (!await confirmAction('导出全部反馈数据', '确认元数据和 synthetic 选择准确？将下载包含脱敏请求内容的全部站点数据，请按所填写许可保管。')) return;
      result.replaceChildren(); if (downloadURL) { URL.revokeObjectURL(downloadURL); downloadURL = ''; }
      await busy(save, async () => {
        try {
          const response = await api('/api/v1/samples/export', { method: 'POST', body: { version: controls.version.input.value.trim(), provenance: controls.provenance.input.value.trim(), license: controls.license.input.value.trim(), synthetic: controls.synthetic.input.value === 'true' } });
          if (!response.dataset || !Array.isArray(response.dataset.samples)) throw new Error('导出响应缺少有效 data.dataset，未生成下载。');
          if (!dialog.isConnected) return;
          downloadURL = URL.createObjectURL(new Blob([JSON.stringify(response.dataset, null, 2) + '\n'], { type: 'application/json;charset=utf-8' }));
          const link = el('a', 'btn', '重新下载 JSON'); link.href = downloadURL; link.download = 'fbi-waf-feedback.json';
          result.append(notice(`数据集已生成，共 ${response.dataset.samples.length} 条。未执行训练；下载文件用于后续人工治理和模型管线。`, 'success'), link, feedbackStatus(response.feedback)); link.click();
        } catch (error) { formFeedback(form, error); }
      });
    } finally { submitting = false; }
  });
}

async function acl(target, ctx) {
  const response = await ctx.get('/api/acl'); if (!ctx.active()) return;
  const original = response.acl || {}; const form = el('form', 'stack'); const grid = el('div', 'form-grid'); const controls = {};
  for (const [key, label, hint] of [
    ['ip_blacklist', 'IP 黑名单', '每行一个合法 IP / CIDR，阻断名单中的来源。'], ['ip_whitelist', 'IP 白名单', '每行一个 IP / CIDR；白名单拥有放行优先级。'],
    ['country_block', '国家 / 地区阻断', '每行一个国家代码，依赖实际地理库。'], ['country_allow', '国家 / 地区允许', '每行一个国家代码。'],
    ['ua_blacklist', 'User-Agent 黑名单', '每行一个非空匹配条目。'], ['method_deny', '禁止 HTTP 方法', '每行一个大写方法，如 TRACE。'],
    ['path_blacklist', '路径黑名单', '每行一个路径匹配条目。'], ['honeypots', '蜜罐路径', '每行一个诱捕路径。'],
  ]) { controls[key] = field(label, list(original[key]).join('\n'), { multiline: true, hint }); grid.append(controls[key].wrap); }
  const save = submitButton('保存访问控制'); append(form, notice('访问控制按整表保存，空白列表将清空对应限制。变更影响所有站点。', 'warning'), panel('全局访问控制', '所有列表每行一项', append(el('div', 'panel-body'), grid, append(el('div', 'form-actions'), el('span', 'save-status', '保存后重新读取服务端。'), save))));
  form.addEventListener('submit', async e => {
    e.preventDefault(); if (!form.reportValidity()) return;
    if (!await confirmAction('更新全局访问控制', '确认替换全局黑白名单与访问限制？错误配置可能影响正常业务访问。')) return;
    await busy(save, async () => { try { const next = { ...original }; Object.entries(controls).forEach(([key, f]) => { next[key] = lines(f.input.value); }); await api('/api/acl', { method: 'PUT', body: { acl: next } }); await api('/api/acl'); ctx.toast('访问控制已保存并重新读取。'); await ctx.reload(); } catch (error) { formFeedback(form, error); } });
  });
  target.replaceChildren(form);
}

async function rules(target, ctx) {
  const query = new URLSearchParams({ limit: '500', q: ctx.params.get('q') || '', file: ctx.params.get('file') || '' });
  const [stats, items] = await Promise.all([ctx.get('/api/rules'), ctx.get(`/api/rules/items?${query}`)]); if (!ctx.active()) return;
  const filter = el('form', 'toolbar'); const q = field('关键词', query.get('q'), { placeholder: '规则 ID、消息或表达式' }); const file = field('规则文件', query.get('file'), { choices: [['', '全部规则文件'], ...list(stats.files).map(x => [x, x])] }); const search = submitButton('查询');
  append(filter, q.wrap, file.wrap, search); filter.addEventListener('submit', e => { e.preventDefault(); ctx.navigate('rules', { q: q.input.value.trim(), file: file.input.value }); });
  const listItems = Array.isArray(items) ? items : list(items.items || items.rules);
  const rows = listItems.map(r => [el('span', 'mono', r.id), append(el('div'), el('strong', '', r.msg || '无描述'), el('div', 'sub mono', `${r.vars || ''} ${r.op || ''} ${r.arg || ''}`)), r.severity || '—', `${r.file || '—'}:${r.line || 0}`, badge(r.disabled ? '已停用' : '已启用', r.disabled ? '' : 'good'), button(r.disabled ? '启用' : '停用', async event => {
    const actionButton = event.currentTarget;
    if (!await confirmAction(r.disabled ? '启用规则' : '停用规则', `确认${r.disabled ? '启用' : '停用'}规则 ${r.id}？状态会持久化并立即作用于新的请求。`)) return;
    await busy(actionButton, async () => { try { await api(`/api/rules/${r.disabled ? 'enable' : 'disable'}`, { method: 'POST', body: { id: String(r.id) } }); ctx.toast('规则状态已更新。'); await ctx.reload(); } catch (e) { ctx.toast(e.message, 'error'); } });
  }, r.disabled ? 'sm' : 'sm danger')]);
  const reload = button('重载规则', async event => {
    const actionButton = event.currentTarget;
    if (!await confirmAction('从磁盘重载规则', '确认重新读取内嵌规则和已配置规则文件？如磁盘配置已修改，新规则会立即生效。')) return;
    await busy(actionButton, async () => { try { const response = await api('/api/rules/reload', { method: 'POST', body: {} }); ctx.toast(`规则已重载：${number(response.rules)} 条。`); await ctx.reload(); } catch (e) { ctx.toast(e.message, 'error'); } });
  }, '', 'refresh');
  target.replaceChildren(append(el('div', 'stack'), append(el('div', 'metric-grid'), metric('已加载规则', number(stats.rules), '真实引擎统计', 'rules'), metric('停用规则', number(stats.disabled), '持久化禁用列表', 'policy'), metric('规则文件', number(list(stats.files).length), '当前加载文件', 'sites'), metric('链式规则', number(stats.chained), '引擎解析统计', 'activity')), list(stats.errors).length ? notice(list(stats.errors).join('；'), 'error') : null, panel('检测规则', `上次加载：${date(stats.loaded_at)} · 最多查询 500 条`, append(el('div'), filter, table(['规则 ID', '描述 / 表达式', '风险', '文件位置', '状态', '操作'], rows, '没有匹配规则'), el('div', 'table-foot', `当前返回 ${rows.length} 条规则`)), reload)));
}

async function subscribe(target, ctx) {
  const value = await ctx.get('/api/subscribe'); if (!ctx.active()) return;
  const form = el('form', 'stack'); const enabled = checkbox('启用安全订阅', value.enabled); const auto = checkbox('自动应用更新', value.auto_apply, '启用后，后台获取的新版本可能直接生效。'); const channel = field('更新通道', value.channel || 'stable', { choices: [['stable', 'stable · 稳定版'], ['beta', 'beta · 测试版']] });
  const controller = new AbortController();
  const active = () => ctx.active() && form.isConnected && !controller.signal.aborted;
  // Abort mutations when routing/logout replaces this view; API also clears all
  // pending requests when credentials change. Never let a late result repaint it.
  const lifecycle = new MutationObserver(() => { if (!form.isConnected) { controller.abort(); lifecycle.disconnect(); } });
  const request = (path, options = {}) => api(path, { ...options, signal: controller.signal });
  const sources = el('div'); const sourceControls = [];
  function addSource(source = {}) {
    const card = el('div', 'source-card'); const enabledSource = checkbox('启用此订阅源', source.enabled !== false); const controls = {
      name: field('源名称', source.name || '', { required: true, maxLength: 128 }), url: field('Manifest 地址', source.url || '', { required: true, hint: 'https://、file:// 或服务端本地路径。' }),
      interval: field('检查间隔 / 秒', source.interval_sec || 3600, { type: 'number', required: true, min: 60, step: 1 }),
      key: field(source.public_key_set ? '替换签名公钥（已配置）' : 'Ed25519 公钥', '', { hint: source.public_key_set ? '留空保留已有公钥；服务端不回显原值。' : 'Base64 公钥。未配置时只校验清单哈希。', multiline: true }),
    };
    const model = { card, source, controls, enabled: enabledSource.input, removed: false }; sourceControls.push(model);
    const remove = button('移除此源', () => { model.removed = true; card.remove(); }, 'sm danger');
    append(card, append(el('div', 'source-top'), enabledSource.wrap, remove), append(el('div', 'form-grid'), ...Object.values(controls).map(f => f.wrap))); sources.append(card);
  }
  list(value.sources).forEach(addSource);
  const feedback = el('div'); const candidateView = el('div', 'stack'); const save = submitButton('保存订阅配置');
  let candidate = value.candidate; let pending = false; let stale = false;
  const check = button('检查更新', () => subscriptionAction('check'), '', 'refresh');
  const stage = button('暂存候选（联网下载）', () => subscriptionAction('stage'));
  const applyCandidate = button('按摘要应用候选（离线）', applyDisplayedCandidate, 'primary');
  const apply = button('拉取并应用（联网）', () => subscriptionAction('apply'));
  const rollback = button('回滚上一版', () => subscriptionAction('rollback'), 'danger');
  const actions = [check, stage, applyCandidate, apply, rollback, save];
  const hasDigest = () => candidate && typeof candidate.digest === 'string' && /^[0-9a-f]{64}$/.test(candidate.digest) && candidate.digest.length === 64;
  function syncActions() { actions.forEach(b => { b.disabled = pending; }); applyCandidate.disabled = pending || stale || !hasDigest(); }
  function renderCandidate() {
    candidateView.replaceChildren(el('h3', '', '已暂存候选'));
    if (!candidate) candidateView.append(notice('暂无暂存候选。请先联网暂存，再核对摘要并离线应用。'));
    else append(candidateView, definition([['候选版本', candidate.version || '未提供'], ['固定摘要', typeof candidate.digest === 'string' ? el('code', 'mono', candidate.digest) : '未提供'], ['暂存时间', date(candidate.staged_at)], ['候选条目', number(list(candidate.files).length)]]), list(candidate.files).length ? jsonDetails(candidate.files, '展开候选条目') : null, !hasDigest() ? notice('候选缺少有效摘要，不能应用。请重新暂存并刷新。', 'warning') : null);
    syncActions();
  }
  function errorFeedback(error) {
    if (!active()) return;
    const message = error.status === 409 ? `${error.message}。候选可能已变化；请重新暂存并刷新后核对摘要。本次不会自动重试或切换摘要。` : error.message;
    const n = notice(message, 'error'); n.setAttribute('role', 'alert'); feedback.replaceChildren(n);
    if (error.status === 409) { stale = true; syncActions(); feedback.append(button('刷新候选状态', () => { if (active() && !pending) ctx.reload(); }, '', 'refresh')); }
  }
  async function exclusive(action) {
    if (pending || !active()) return; pending = true; syncActions();
    try { await action(); } catch (error) { errorFeedback(error); }
    finally { pending = false; if (active()) syncActions(); }
  }
  async function applyDisplayedCandidate() {
    if (!hasDigest() || stale) return;
    // Capture exactly the summary shown at click time, before any confirmation await.
    const digest = candidate.digest; const version = candidate.version || '未提供';
    await exclusive(async () => {
      if (!await confirmAction('按固定摘要离线应用候选', `候选版本：${version}；固定摘要：${digest}。确认仅应用该摘要绑定的本地候选文件？不会重新从订阅源拉取，规则会立即生效。`)) return;
      if (!active()) return;
      const result = await request('/api/subscribe/apply-candidate', { method: 'POST', body: { digest } });
      if (!active()) return;
      feedback.replaceChildren(notice(`候选应用完成：版本 ${result.version || version}；摘要 ${digest}。`, 'success'), jsonDetails(result, '查看服务端应用结果'));
      ctx.toast('固定摘要候选已应用。'); await ctx.reload();
    });
  }
  async function subscriptionAction(action) {
    await exclusive(async () => {
      if (action === 'apply' || action === 'rollback') {
        if (!await confirmAction(action === 'rollback' ? '回滚上一版本' : '联网拉取并应用更新', action === 'rollback' ? '服务端将回滚到可用的上一版本。该操作会立即影响防护规则。' : '兼容操作：服务端将联网从当前启用订阅源重新拉取并应用更新，不绑定当前展示的候选摘要，规则会立即生效。')) return;
        if (!active()) return;
      }
      const result = await request(`/api/subscribe/${action}`, { method: 'POST', body: {} });
      if (!active()) return;
      if (action === 'stage') { candidate = result.candidate; stale = false; renderCandidate(); }
      const message = action === 'stage' ? candidate ? '候选已暂存，尚未应用。请核对版本、固定摘要和条目。' : '服务端未返回候选；当前没有可应用的暂存内容。' : action === 'check' ? `检查完成：${result.updated ? '发现更新' : '没有新更新'}；版本 ${result.version || '未提供'}。` : `操作完成：版本 ${result.version || '未提供'}。`;
      const n = notice(message, 'success'); n.setAttribute('role', 'status'); feedback.replaceChildren(n, jsonDetails(result, '查看服务端更新结果'));
      if (action === 'apply' || action === 'rollback') { ctx.toast('更新操作已完成。'); await ctx.reload(); }
    });
  }
  renderCandidate();
  append(form, panel('更新状态', '由服务端更新器报告；暂存不代表已应用', append(el('div', 'panel-body stack'), definition([['当前版本', value.installed?.version || '尚未安装订阅版本'], ['应用时间', date(value.installed?.applied_at)], ['更新条目', number(value.installed?.items)], ['最近错误', value.last_error || '无已报告错误']]), candidateView, append(el('div', 'actions'), check, stage, applyCandidate, apply, rollback), feedback)), panel('订阅配置', '管理可信内容源与应用方式', append(el('div', 'panel-body stack'), append(el('div', 'form-grid'), enabled.wrap, auto.wrap, channel.wrap), notice('公钥不会在读取接口中回显。已配置公钥留空时，本控制台会保留原公钥，避免误清空验签配置。'), sources, button('添加订阅源', () => addSource(), '', 'plus'), append(el('div', 'form-actions'), el('span', 'save-status', '保存后将重新读取订阅配置。'), save))), panel('可用版本历史', '回滚操作使用服务端可用的上一版本', list(value.history).length ? append(el('div', 'panel-body'), jsonDetails(value.history, '展开真实版本历史')) : empty('暂无历史版本', '成功应用更新后，服务端将维护可回滚版本。')));
  form.addEventListener('submit', async e => {
    e.preventDefault(); if (!form.reportValidity()) return;
    await exclusive(async () => {
      if (!await confirmAction('保存订阅配置', '确认更新订阅源和自动应用选项？启用自动应用后，新版本可能在后台直接生效。')) return;
      if (!active()) return;
      // Only read genuine configuration when retaining an existing public key.
      const retained = sourceControls.filter(x => !x.removed && x.source.public_key_set && !x.controls.key.input.value.trim());
      let originalSources = [];
      if (retained.length) { const config = await request('/api/config'); if (!active()) return; originalSources = list(config.subscribe?.sources); }
      const body = { enabled: enabled.input.checked, channel: channel.input.value, auto_apply: auto.input.checked, sources: sourceControls.filter(x => !x.removed).map(x => {
        const previous = originalSources.find(s => s.name === x.source.name && s.url === x.source.url);
        let publicKey = x.controls.key.input.value.trim();
        if (!publicKey && x.source.public_key_set) { if (!previous?.public_key || previous.public_key === '**redacted**') throw new Error(`无法安全保留订阅源 ${x.source.name} 的公钥，请填写新的公钥后保存。`); publicKey = previous.public_key; }
        return { name: x.controls.name.input.value.trim(), url: x.controls.url.input.value.trim(), enabled: x.enabled.checked, interval_sec: Number(x.controls.interval.input.value), public_key: publicKey };
      }) };
      await request('/api/subscribe', { method: 'PUT', body }); if (!active()) return;
      await request('/api/subscribe'); if (!active()) return; ctx.toast('订阅配置已保存并重新读取。'); await ctx.reload();
    });
  });
  target.replaceChildren(form); lifecycle.observe(document.body, { childList: true, subtree: true });
}

async function probes(target, ctx) {
  const results = await Promise.allSettled([ctx.get('/api/v1/rasp/probes'), ctx.get('/api/v1/nodes')]); if (!ctx.active()) return;
  const stack = el('div', 'stack');
  if (results[0].status === 'fulfilled') {
    const data = results[0].value; const rows = list(data.probes).map(p => {
      const next = p.mode === 'block' ? 'alert' : 'block';
      const update = button(next === 'block' ? '切换阻断' : '切换告警', async event => {
        const actionButton = event.currentTarget;
        if (!await confirmAction('更新探针策略', `确认将探针「${p.id}」切换为${next === 'block' ? '阻断' : '仅告警'}？策略将在后续心跳轮询下发。`)) return;
        await busy(actionButton, async () => { try { await api('/api/v1/rasp/probes', { method: 'PUT', body: { id: p.id, mode: next } }); await api('/api/v1/rasp/probes'); ctx.toast('探针目标策略已保存，等待心跳下发。'); await ctx.reload(); } catch (error) { ctx.toast(error.message, 'error'); } });
      }, next === 'block' ? 'sm danger' : 'sm');
      if (!p.online && next === 'block') { update.disabled = true; update.title = '离线探针不能下发阻断策略'; }
      return [p.id || p.probe_id, p.site_id, `${p.runtime || '—'} ${p.version || ''}`, badge(p.online ? '在线' : '离线', p.online ? 'good' : ''), date(p.last_seen || p.last_heartbeat), append(el('div'), badge(p.mode === 'block' ? '目标：阻断' : '目标：告警', p.mode === 'block' ? 'warn' : 'info'), el('div', 'sub', p.block_enabled ? '实际阻断已启用' : '实际阻断未启用')), update];
    });
    stack.append(panel('RASP 探针', '异步上报，不阻塞原始 HTTP 请求', append(el('div'), table(['探针 ID', '站点', '运行时', '状态', '最近心跳', '策略', '操作'], rows, '尚未接入探针'), append(el('div', 'panel-body'), notice(data.message || '探针必须完成真实注册与 mTLS 认证后才会出现在这里。离线探针不能接收阻断策略。策略保存在有界内存注册表，进程重启后需重新注册。'), jsonDetails(data, '查看探针注册状态')))));
  } else stack.append(panel('RASP 探针', '', append(el('div', 'panel-body'), notice(results[0].reason.message, 'error'))));
  if (results[1].status === 'fulfilled') {
    const data = results[1].value; stack.append(panel('运行节点', data.cluster_supported === false ? '当前为本机视图，尚未启用集群发现' : '真实节点状态', append(el('div', 'panel-body stack'), list(data.nodes).length ? jsonDetails(data.nodes, '查看节点运行信息') : empty('未返回节点', '服务端未提供在线节点。'), data.cluster_supported === false ? notice('当前 API 明确报告不支持集群发现。此处不会展示模拟集群。') : null)));
  } else stack.append(panel('运行节点', '', append(el('div', 'panel-body'), notice(results[1].reason.message, 'error'))));
  target.replaceChildren(stack);
}

async function system(target, ctx) {
  const results = await Promise.allSettled([
    ctx.get('/api/v1/system/metrics'),
    ctx.get('/api/v1/stats/overview'),
    ctx.get('/api/v1/webhook'),
    ctx.get('/api/v1/system/console-cert'),
  ]);
  if (!ctx.active()) return;
  const stack = el('div', 'stack');

  const liveMetricsWrap = el('div', 'stack');
  function renderLiveMetrics(d) {
    const kpiCell = (label, value, meta, tone = '') => append(
      el('div', 'kpi-cell'),
      el('div', 'kpi-label', label),
      el('div', `kpi-num${tone ? ' ' + tone : ''}`, value),
      el('div', 'kpi-meta', meta)
    );
    const strip = append(
      el('div', 'kpi-strip'),
      kpiCell('CPU 使用率', `${number(d.cpu_pct, 1)}%`, `${number(d.num_cpu)} 核 · 负载 ${number(d.load1, 2)}`, Number(d.cpu_pct) > 85 ? 'bad' : (Number(d.cpu_pct) > 65 ? 'warn' : '')),
      kpiCell('系统内存占用', d.mem_total_mb ? `${number(d.mem_used_pct, 1)}%` : `${number(d.mem_rss_mb, 1)} MB`, d.mem_total_mb ? `${number(d.mem_used_mb, 0)} / ${number(d.mem_total_mb, 0)} MB` : '进程 RSS', Number(d.mem_used_pct) > 85 ? 'warn' : ''),
      kpiCell('WAF 进程内存', `${number(d.mem_rss_mb, 1)} MB`, `Goroutines ${number(d.goroutines)}`),
      kpiCell('实时 QPS', number(d.qps_5s || d.qps_1m || 0, 2), `1 分钟均值 ${number(d.qps_1m, 2)}`),
      kpiCell('活跃连接', number(d.open_conns), `已运行 ${number(d.uptime_s)} 秒`),
      kpiCell('可用磁盘', `${number(d.disk_free_mb)} MB`, `${d.hostname || '本机'} · ${d.os || 'linux'}/${d.arch || 'amd64'}`)
    );
    const detail = panel(
      '本机实时资源监控',
      `每 5 秒自动刷新 · 最近采样 ${d.sampled_at ? date(d.sampled_at) : '刚刚'}`,
      append(el('div', 'panel-body stack'), definition([
        ['主机名 / 平台', `${d.hostname || '—'} (${d.os || 'linux'}/${d.arch || 'amd64'})`],
        ['产品版本 / Go', `v${d.version || '1.3.3'} · ${d.go_version || '—'}`],
        ['系统负载 (1m / 5m / 15m)', `${number(d.load1, 2)} / ${number(d.load5, 2)} / ${number(d.load15, 2)}`],
        ['连续运行时长', `${number(d.uptime_s)} 秒`],
        ['活跃 Socket 连接', number(d.open_conns)],
        ['控制台自防护盾', d.console_shield ? `已开启（累计拦截 ${number(d.console_shield.blocked_total)} 次 · 活跃封禁 ${number(d.console_shield.active_bans)}）` : '已开启'],
        ['可用磁盘空间', `${number(d.disk_free_mb)} MB`],
      ]), jsonDetails(d, '查看原始采样 JSON')),
      badge('实时更新中 · 5s', 'good', true)
    );
    liveMetricsWrap.replaceChildren(strip, detail);
  }

  if (results[0].status === 'fulfilled') {
    renderLiveMetrics(results[0].value || {});
    stack.append(liveMetricsWrap);
    const timer = setInterval(async () => {
      if (!ctx.active() || !liveMetricsWrap.isConnected) { clearInterval(timer); return; }
      try {
        const fresh = await ctx.get('/api/v1/system/metrics');
        if (ctx.active() && liveMetricsWrap.isConnected && fresh) renderLiveMetrics(fresh);
      } catch {}
    }, 5000);
  } else {
    stack.append(notice(results[0].reason.message, 'error'));
  }

  if (results[1].status === 'fulfilled') {
    const d = results[1].value;
    stack.append(panel('产品与防护信息', '', append(el('div', 'panel-body'), definition([
      ['产品版本', `v${d.version || '1.3.3'}`],
      ['全局防护模式', modeName(d.mode)],
      ['受保护站点', number(typeof d.sites === 'number' ? d.sites : d.sites?.length)],
      ['已加载规则', `${number(d.rules?.rules)} 条`],
      ['管理 API 认证', '支持 Basic 认证与 API Token'],
      ['控制台资源', '本地内嵌 · 无外部依赖'],
    ]), jsonDetails(d, '查看完整总览响应'))));
  } else stack.append(notice(results[1].reason.message, 'error'));

  if (results[3].status === 'fulfilled') stack.append(consoleCertPanel(results[3].value, ctx));
  else stack.append(panel('控制台 HTTPS 证书', '无法读取证书状态', append(el('div', 'panel-body'), notice(results[3].reason.message, 'error'))));

  if (results[2].status === 'fulfilled') stack.append(webhookForm(results[2].value, ctx));
  else stack.append(panel('Webhook 告警通知', '无法读取配置', append(el('div', 'panel-body'), notice(results[2].reason.message, 'error'))));
  target.replaceChildren(stack);
}

function consoleCertPanel(info, ctx) {
  const wrap = el('div', 'stack');
  wrap.append(definition([
    ['证书状态', info.configured ? (info.is_self_signed ? '已启用（自签证书）' : '已启用（自定义证书）') : '未配置 HTTPS 证书'],
    ['证书主题 (Subject)', info.subject || '—'],
    ['签发者 (Issuer)', info.issuer || '—'],
    ['SAN 扩展', Array.isArray(info.sans) && info.sans.length ? info.sans.join(', ') : '—'],
    ['有效期至', info.not_after ? `${date(info.not_after)}（剩余 ${number(info.days_left)} 天）` : '—'],
    ['SHA-256 指纹', info.sha256_fingerprint || '—'],
    ['证书路径', info.cert_file || '—'],
    ['私钥路径', info.key_file || '—'],
  ]));
  if (info.error) wrap.append(notice(info.error, 'error'));
  if (info.hot_reload_note) wrap.append(notice(info.hot_reload_note));

  // Replace certificate form (supports file upload or PEM paste)
  const form = el('form', 'stack');
  const certArea = field('新证书内容（PEM / fullchain.pem）', '', { rows: 5, required: true, placeholder: '-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----' });
  const keyArea = field('新私钥内容（PEM / privkey.key，提交后不回显）', '', { rows: 5, required: true, placeholder: '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----' });

  const fileRow = el('div', 'actions');
  const makePicker = (label, targetInput) => {
    const inp = el('input'); inp.type = 'file'; inp.accept = '.pem,.crt,.cer,.key,.txt'; inp.style.display = 'none';
    inp.addEventListener('change', async () => {
      const f = inp.files?.[0]; if (!f) return;
      targetInput.value = await f.text();
      ctx.toast(`已载入文件 ${f.name}`);
      inp.value = '';
    });
    const btn = button(label, () => inp.click(), 'sm');
    return append(el('span'), btn, inp);
  };
  fileRow.append(makePicker('从本地选择证书文件', certArea.input), makePicker('从本地选择私钥文件', keyArea.input));

  const saveBtn = submitButton('校验并热更换证书');
  const selfSignBtn = button('重新生成自签证书', () => {
    const dlg = el('dialog', 'modal confirm');
    const head = el('div', 'modal-head');
    const closeBtn = el('button', 'modal-close', '×');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
    append(head, el('h2', '', '重新生成控制台自签证书'), closeBtn);
    const f = el('form', 'modal-body stack');
    const cnInp = field('主域名或服务器 IP（自动附加 localhost 与 127.0.0.1）', window.location.hostname || 'localhost', { required: true });
    const daysSel = field('证书有效期', '3650', { choices: [['365', '1 年 (365 天)'], ['1095', '3 年 (1095 天)'], ['3650', '10 年 (3650 天)']] });
    const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
    const goBtn = submitButton('确认签发并热加载');
    append(f, cnInp.wrap, daysSel.wrap, append(el('div', 'form-actions'), cancelBtn, goBtn));
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      if (!f.reportValidity()) return;
      await busy(goBtn, async () => {
        try {
          await api('/api/v1/system/console-cert/selfsign', { method: 'POST', body: { common_name: cnInp.input.value.trim(), days: Number(daysSel.input.value) || 3650 } });
          dlg.close(); dlg.remove();
          ctx.toast('已重新生成自签 HTTPS 证书，2 秒内自动热加载生效。');
          await ctx.reload();
        } catch (error) { formFeedback(f, error); }
      });
    });
    append(dlg, head, f);
    document.body.append(dlg);
    dlg.showModal();
    dlg.addEventListener('cancel', () => dlg.remove());
  }, 'sm');

  append(form, fileRow, certArea.wrap, keyArea.wrap, append(el('div', 'form-actions'), selfSignBtn, saveBtn));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!form.reportValidity()) return;
    if (!await confirmAction('更换控制台 HTTPS 证书', '确认使用新提交的证书与私钥替换当前控制台证书？服务端会先校验公私钥匹配性并备份旧证书，替换后 2 秒内自动热加载。')) return;
    await busy(saveBtn, async () => {
      try {
        await api('/api/v1/system/console-cert', { method: 'PUT', body: { cert_pem: certArea.input.value.trim(), key_pem: keyArea.input.value.trim() } });
        certArea.input.value = ''; keyArea.input.value = '';
        ctx.toast('控制台 HTTPS 证书已更换，2 秒内自动热加载生效。');
        await ctx.reload();
      } catch (error) { keyArea.input.value = ''; formFeedback(form, error); }
    });
  });

  wrap.append(form);
  return panel('控制台 HTTPS 证书', '支持上传/粘贴自定义证书热更换，或一键重签自签证书', append(el('div', 'panel-body'), wrap));
}

function webhookForm(data, ctx) {
  const current = data.config || {}; const delivery = data.status || {};
  const form = el('form', 'stack');
  const enabled = checkbox('启用异步告警推送', current.enabled, '启用后，真实融合告警进入服务端有界通知队列。');
  const url = field('接收地址', current.url || '', { type: 'url', placeholder: 'https://alerts.example.com/waf', hint: '必须为 HTTPS，禁止 URL 内携带用户名、密码或片段；服务端还会检查目的地址。' });
  const secret = field(data.secret_configured ? '替换签名密钥（已配置）' : '签名密钥', '', { type: 'password', autocomplete: 'new-password', maxLength: 4096, hint: data.secret_configured ? '原密钥不会返回。留空保留当前密钥，填写至少 32 字节以替换。' : '至少 32 字节，保存后不会回显。' });
  const queue = field('待发送队列容量', current.queue_capacity ?? 0, { type: 'number', min: 0, max: 10000, step: 1, required: true, hint: '0 使用默认 128；保存后即时生效。' });
  const failedQueue = field('失败队列容量', current.failed_queue_capacity ?? 0, { type: 'number', min: 0, max: 100000, step: 1, required: true, hint: '0 使用默认 100000；超限丢弃最旧通知并报告告警。' });
  const events = field('推送事件类型', (current.event_types || []).join(', '), { placeholder: 'BLOCK, OBSERVE', hint: '填写 ALLOW、OBSERVE、BLOCK，以逗号分隔。留空推送全部类型。' });
  const timeout = field('请求超时 / 秒', current.timeout_sec ?? 0, { type: 'number', min: 0, max: 60, step: 1, required: true, hint: '0 使用服务端默认超时。' });
  const retries = field('最大重试次数', current.max_retries ?? 3, { type: 'number', min: 0, max: 3, step: 1, required: true, hint: '依次等待 1 / 5 / 30 秒。0 禁用即时重试；最终失败持久入队，每分钟补发。' });
  const save = submitButton('保存 Webhook');
  append(form, enabled.wrap, append(el('div', 'form-grid'), url.wrap, secret.wrap, queue.wrap, failedQueue.wrap, events.wrap, timeout.wrap, retries.wrap), definition([['接收端 HTTP 2xx ACK', number(delivery.delivered)], ['即时发送耗尽重试', number(delivery.failed)], ['待发送', number(delivery.pending)], ['失败积压', number(delivery.failed_backlog)], ['失败队列持久化', delivery.failed_queue_durable ? '已落盘' : '尚无落盘确认'], ['队列丢弃', number(delivery.dropped)], ['累计重试', number(delivery.retries)], ['队列告警', delivery.queue_warning || '无'], ['最近错误', delivery.last_error || '无已报告错误']]), notice('HTTP 2xx 仅代表接收端已应答，不代表下游处理完成。关闭推送时保留失败队列；更换地址后旧地址积压不会转发给新地址。'), append(el('div', 'form-actions'), el('span', 'save-status', '保存配置不会发送测试通知。'), save));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!form.reportValidity()) return;
    if (enabled.input.checked && !/^https:\/\//i.test(url.input.value.trim())) { formFeedback(form, new Error('启用 Webhook 时，接收地址必须为 HTTPS。')); return; }
    if (secret.input.value && new TextEncoder().encode(secret.input.value).length < 32) { formFeedback(form, new Error('Webhook 签名密钥必须至少为 32 字节。')); return; }
    if (enabled.input.checked && !data.secret_configured && !secret.input.value) { formFeedback(form, new Error('首次启用时必须配置至少 32 字节的签名密钥。')); return; }
    const eventTypes = events.input.value.split(',').map(value => value.trim().toUpperCase()).filter(Boolean);
    if (eventTypes.some(value => !['ALLOW', 'OBSERVE', 'BLOCK'].includes(value))) { formFeedback(form, new Error('事件类型仅支持 ALLOW、OBSERVE、BLOCK。')); return; }
    if (!await confirmAction('保存告警通知配置', '确认修改 Webhook 接收地址和签名设置？后续真实告警将按此配置异步发送。')) return;
    await busy(save, async () => {
      try {
        const body = { enabled: enabled.input.checked, url: url.input.value.trim(), queue_capacity: Number(queue.input.value), failed_queue_capacity: Number(failedQueue.input.value), event_types: eventTypes, timeout_sec: Number(timeout.input.value), max_retries: Number(retries.input.value) };
        if (secret.input.value) body.secret = secret.input.value;
        await api('/api/v1/webhook', { method: 'PUT', body }); secret.input.value = '';
        await api('/api/v1/webhook'); ctx.toast('Webhook 配置已保存并重新读取，原密钥不会回显。'); await ctx.reload();
      } catch (error) { secret.input.value = ''; formFeedback(form, error); }
    });
  });
  return panel('Webhook 告警通知', '异步队列 · 签名密钥仅在更换时提交', append(el('div', 'panel-body'), form));
}
