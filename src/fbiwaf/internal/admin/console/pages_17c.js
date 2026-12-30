import { api } from './api.js';
import { el, append, button, badge, notice, empty, panel, table, field, checkbox, confirmAction, busy, formFeedback, date, number } from './ui.js';

function showCopyModal(title, desc, value, extraLink) {
  const dlg = el('dialog', 'modal confirm');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', title), closeBtn);
  const body = el('div', 'modal-body stack');
  const inp = field(desc, value, { readOnly: true, mono: true });
  const copyBtn = button('一键复制', async () => {
    try { await navigator.clipboard.writeText(value); copyBtn.textContent = '已复制'; }
    catch { inp.input.select(); document.execCommand('copy'); copyBtn.textContent = '已复制'; }
  }, 'primary sm');
  const doneBtn = button('关闭', () => { dlg.close(); dlg.remove(); }, 'sm');
  append(body, inp.wrap, append(el('div', 'form-actions'), extraLink || null, copyBtn, doneBtn));
  append(dlg, head, body);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

function submitButton(text) {
  const b = button(text, null, 'primary');
  b.type = 'submit';
  return b;
}

function definition(items) {
  const grid = el('dl', 'kv-grid');
  items.forEach(([k, v]) => {
    const item = el('div', 'kv-item');
    append(item, el('dt', '', k), el('dd', '', v === undefined || v === null || v === '' ? '—' : String(v)));
    grid.append(item);
  });
  return grid;
}

function statGrid(items) {
  const grid = el('div', 'stat-grid');
  items.forEach(([label, val, tone = 'teal', sub = '']) => {
    const tile = el('div', `stat-tile tone-${tone}`);
    const head = append(el('div', 'stat-head'), el('span', 'stat-label', label), el('span', 'stat-dot'));
    const value = el('div', 'stat-value', val === undefined || val === null || val === '' ? '0' : String(val));
    append(tile, head, value, sub ? el('div', 'stat-sub', sub) : null);
    grid.append(tile);
  });
  return grid;
}

export const pageInfo17C = {
  analytics: ['流量分析与态势大屏', '实时 QPS、PV/UV、拦截统计分析与只读态势大屏分享链接。', 'ANALYTICS & BIGSCREEN'],
  certs: ['HTTPS 证书与 ACME', '一键申请 Let\'s Encrypt 免费证书、自动续签与控制台证书热更换。', 'CERTIFICATES'],
  semantic: ['语义分析引擎 (15 模块)', '逐类配置 15 大语义攻击检测模块、灵敏度与 6 套预置策略模板。', 'SEMANTIC ENGINE'],
  feedhub: ['全球开源威胁情报中心', '聚合全球 20 大权威免费开源威胁情报与攻击规则库，自动定时同步、去重合并并热生效。', 'OSINT FEED HUB'],
  traffic: ['流量防护', '等候室排队削峰、高级频率限制/单 URL CC 与请求防重放。', 'TRAFFIC PROTECTION'],
  custom_rules: ['自定义规则', '多条件 AND/OR 编排、冲突检测、无副作用沙箱测试与惩罚列表。', 'CUSTOM RULES'],
  ip_groups: ['IP 组与 JA4 情报', '内置与自定义 IP 组、黑白优先级切换与社区恶意 JA4 情报。', 'IP GROUPS & JA4'],
  site_auth: ['站点认证与 SSO', '站点访问口令保护、统一认证 SSO 与访客授权审批。', 'SITE AUTH & SSO'],
  ai_ops: ['AI 防御维护中心', '接入 OpenAI 兼容推理模型，支持可用模型拉取、最小推理验证、9 大防御维护任务与严格人工审批门禁。', 'AI MAINTENANCE'],
  tools: ['自检、诊断与 OpenAPI', '一键模拟攻击自检、上游 502 诊断、脱敏配置导入导出、默认基线恢复、API Token 与 Swagger 文档。', 'TOOLS & OPENAPI'],
  ops: ['运维治理与外发', '多渠道告警通知（飞书/钉钉/企业微信）、Syslog 外发（不含 Body）与数据保留合规基线。', 'OPERATIONS'],
  users: ['用户与权限组', '细分控制台用户组权限、管理子账号成员，以及修改管理员用户名与登录密码。', 'USERS & RBAC'],
};

export async function renderPage17C(name, target, ctx) {
  const fn = { analytics, certs, semantic, feedhub, traffic, custom_rules, ip_groups, site_auth, ai_ops, tools, ops, users }[name];
  if (!fn) return false;
  await fn(target, ctx);
  return true;
}

/* ==================== 1) 证书管理 · 统一 HTTPS 证书库与一键申请 ==================== */
function openAddCertModal(ctx) {
  const dlg = el('dialog', 'modal');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', '添加 HTTPS 证书'), closeBtn);

  const body = el('div', 'modal-body');
  const tabBar = el('div', 'cert-tabs');
  const pane = el('div', 'stack');

  const tabs = [
    ['acme', '免费申请证书'],
    ['upload', '上传已有证书'],
    ['selfsign', '生成自签证书'],
  ];

  function renderTab(activeKey) {
    tabBar.replaceChildren();
    tabs.forEach(([k, label]) => {
      const b = el('button', `cert-tab${k === activeKey ? ' active' : ''}`, label);
      b.type = 'button';
      b.addEventListener('click', () => renderTab(k));
      tabBar.append(b);
    });

    if (activeKey === 'acme') {
      const f = el('form', 'stack');
      const domInp = field('申请域名（支持多个，逗号分隔）', '', { required: true, placeholder: 'example.com, www.example.com' });
      const emailInp = field('联系邮箱（用于 Let\'s Encrypt 账户注册与到期提醒）', '', { required: true, type: 'email', placeholder: 'admin@example.com' });
      const autoRenewChk = checkbox('自动续签（到期前 30 天自动通过 HTTP-01 续签并热加载）', true);
      const consoleChk = checkbox('签发后自动应用为控制台 HTTPS 证书', false);
      const stagingChk = checkbox('使用测试环境 (Let\'s Encrypt Staging)', false, '用于验证域名解析与 80 端口连通性，避免触发生产限额。');
      const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
      const submitBtn = submitButton('立即申请');
      append(f,
        notice('前置要求：请先将域名 DNS A 记录解析至本服务器公网 IP，并确保 80 端口可正常访问（内置 /.well-known/acme-challenge/ 自动验证）。'),
        append(el('div', 'form-grid'), domInp.wrap, emailInp.wrap),
        autoRenewChk.wrap, consoleChk.wrap, stagingChk.wrap,
        append(el('div', 'form-actions'), cancelBtn, submitBtn)
      );
      f.addEventListener('submit', async ev => {
        ev.preventDefault(); if (!f.reportValidity()) return;
        const domains = domInp.input.value.split(',').map(x => x.trim()).filter(Boolean);
        if (!domains.length) { formFeedback(f, new Error('请填写至少一个域名')); return; }
        await busy(submitBtn, async () => {
          try {
            await api('/api/v1/certs/acme/obtain', {
              method: 'POST',
              body: {
                domains,
                email: emailInp.input.value.trim(),
                auto_renew: autoRenewChk.input.checked,
                apply_to_console: consoleChk.input.checked,
                staging: stagingChk.input.checked,
              }
            });
            ctx.toast('免费 HTTPS 证书申请成功并已自动安装！');
            dlg.close(); dlg.remove();
            await ctx.reload();
          } catch (err) { formFeedback(f, err); }
        });
      });
      pane.replaceChildren(f);
    } else if (activeKey === 'upload') {
      const f = el('form', 'stack');
      const certArea = field('证书文件 (CRT / PEM，支持完整证书链)', '', { rows: 5, required: true, placeholder: '-----BEGIN CERTIFICATE-----' });
      const keyArea = field('私钥文件 (KEY / PEM)', '', { rows: 5, required: true, placeholder: '-----BEGIN PRIVATE KEY-----' });
      const pickers = el('div', 'actions');
      const makePicker = (label, inp) => {
        const fi = el('input'); fi.type = 'file'; fi.accept = '.pem,.crt,.cer,.key'; fi.style.display = 'none';
        fi.addEventListener('change', async () => {
          if (fi.files?.[0]) {
            inp.value = await fi.files[0].text();
            ctx.toast(`已读取 ${fi.files[0].name}`);
            fi.value = '';
          }
        });
        return append(el('span'), button(label, () => fi.click(), 'sm'), fi);
      };
      pickers.append(makePicker('上传证书文件', certArea.input), makePicker('上传私钥文件', keyArea.input));
      const consoleChk = checkbox('同时应用为控制台 HTTPS 证书（2 秒内热加载生效）', false);
      const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
      const submitBtn = submitButton('校验并保存证书');
      append(f,
        notice('系统将自动校验证书链与私钥匹配关系、解析关联域名与有效期，并自动绑定至匹配的受保护站点。'),
        pickers, certArea.wrap, keyArea.wrap, consoleChk.wrap,
        append(el('div', 'form-actions'), cancelBtn, submitBtn)
      );
      f.addEventListener('submit', async ev => {
        ev.preventDefault(); if (!f.reportValidity()) return;
        await busy(submitBtn, async () => {
          try {
            await api('/api/v1/certs/upload', {
              method: 'POST',
              body: {
                cert_pem: certArea.input.value.trim(),
                key_pem: keyArea.input.value.trim(),
                apply_to_console: consoleChk.input.checked,
              }
            });
            ctx.toast('HTTPS 证书已上传并生效！');
            dlg.close(); dlg.remove();
            await ctx.reload();
          } catch (err) { formFeedback(f, err); }
        });
      });
      pane.replaceChildren(f);
    } else {
      const f = el('form', 'stack');
      const cnInp = field('绑定域名或服务器 IP', window.location.hostname || 'localhost', { required: true, placeholder: '223.254.129.201 或 waf.local' });
      const daysInp = field('有效期（天）', '3650', { type: 'number', min: 1, max: 3650 });
      const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
      const submitBtn = submitButton('生成并热加载控制台自签证书');
      append(f,
        notice('适用于无公网域名或内网部署场景，自动签发带 SAN 扩展的自签证书并在 2 秒内热加载至控制台。'),
        append(el('div', 'form-grid'), cnInp.wrap, daysInp.wrap),
        append(el('div', 'form-actions'), cancelBtn, submitBtn)
      );
      f.addEventListener('submit', async ev => {
        ev.preventDefault(); if (!f.reportValidity()) return;
        await busy(submitBtn, async () => {
          try {
            await api('/api/v1/system/console-cert/selfsign', {
              method: 'POST',
              body: { common_name: cnInp.input.value.trim(), days: Number(daysInp.input.value) || 3650 }
            });
            ctx.toast('自签证书已签发，2 秒内热加载生效！');
            dlg.close(); dlg.remove();
            await ctx.reload();
          } catch (err) { formFeedback(f, err); }
        });
      });
      pane.replaceChildren(f);
    }
  }

  renderTab('acme');
  append(body, tabBar, pane);
  append(dlg, head, body);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

async function certs(target, ctx) {
  const [consoleRes, acmeRes] = await Promise.allSettled([
    ctx.get('/api/v1/system/console-cert'),
    ctx.get('/api/v1/certs/acme'),
  ]);
  if (!ctx.active()) return;
  const stack = el('div', 'stack');

  const items = acmeRes.status === 'fulfilled' ? (acmeRes.value.items || []) : [];
  const consoleInfo = consoleRes.status === 'fulfilled' ? consoleRes.value : null;

  const validCount = items.filter(c => c.days_left > 0).length + (consoleInfo?.configured ? 1 : 0);
  const expiringCount = items.filter(c => c.days_left > 0 && c.days_left <= 30).length + (consoleInfo?.configured && consoleInfo.days_left > 0 && consoleInfo.days_left <= 30 ? 1 : 0);
  const expiredCount = items.filter(c => c.days_left <= 0).length + (consoleInfo?.configured && consoleInfo.days_left <= 0 ? 1 : 0);

  stack.append(panel('HTTPS 证书概览', '统一管理站点与控制台 SSL/TLS 证书，支持 ACME 自动续签与无重启热加载', append(el('div', 'panel-body'), statGrid([
    ['证书总数', number(items.length + (consoleInfo?.configured ? 1 : 0)), 'teal', '站点 + 控制台'],
    ['有效证书', number(validCount), 'emerald', '正常运行中'],
    ['即将到期 (≤30天)', number(expiringCount), expiringCount > 0 ? 'amber' : 'sky', expiringCount > 0 ? '建议及时续签' : '状态良好'],
    ['已过期证书', number(expiredCount), expiredCount > 0 ? 'rose' : 'emerald', expiredCount > 0 ? '请立即处理' : '无过期风险'],
  ]))));

  // Action bar: "+ 添加证书" + "检查并续签"
  const addCertBtn = button('+ 添加证书', () => openAddCertModal(ctx), 'primary sm');
  const renewAllBtn = button('检查并续签即将到期', async () => {
    await busy(renewAllBtn, async () => {
      try {
        const r = await api('/api/v1/certs/acme/renew', { method: 'POST', body: { all: true } });
        ctx.toast(`续签巡检完成，本次续签 ${r.renewed || 0} 张证书。`);
        await ctx.reload();
      } catch (e) { ctx.toast(e.message, 'error'); }
    });
  }, 'sm');
  const headerActions = append(el('div', 'actions'), renewAllBtn, addCertBtn);

  const daysBadge = days => {
    const cls = days <= 0 ? 'cert-days-bad' : (days <= 30 ? 'cert-days-warn' : 'cert-days-ok');
    return el('span', cls, days <= 0 ? '已过期' : `剩余 ${number(days)} 天`);
  };

  const rows = items.map(c => {
    const src = c.source || 'acme';
    const srcBadge = src === 'upload' ? badge('手动上传', 'info') : badge('ACME 免费申请', 'good');
    const domWrap = el('div');
    domWrap.append(el('strong', '', c.domain));
    if (Array.isArray(c.domains) && c.domains.length) {
      const chips = el('div', 'cert-domains');
      c.domains.slice(0, 4).forEach(d => chips.append(el('span', 'cert-chip', d)));
      if (c.domains.length > 4) chips.append(el('span', 'cert-chip', `+${c.domains.length - 4}`));
      domWrap.append(chips);
    }

    const acts = el('div', 'actions');
    if (src === 'acme') {
      const renewOne = button('续签', async () => {
        await busy(renewOne, async () => {
          try {
            await api('/api/v1/certs/acme/renew', { method: 'POST', body: { domain: c.domain } });
            ctx.toast(`证书 ${c.domain} 续签成功！`);
            await ctx.reload();
          } catch (e) { ctx.toast(e.message, 'error'); }
        });
      }, 'sm');
      acts.append(renewOne);
    }
    if (!c.apply_to_console) {
      const applyBtn = button('设为控制台', async () => {
        if (!await confirmAction('更换控制台证书', `确认将 ${c.domain} 的证书设为控制台 HTTPS 证书？`)) return;
        await busy(applyBtn, async () => {
          try {
            await api('/api/v1/certs/apply-console', { method: 'POST', body: { domain: c.domain } });
            ctx.toast('已设为控制台 HTTPS 证书（2 秒内热加载生效）');
            await ctx.reload();
          } catch (e) { ctx.toast(e.message, 'error'); }
        });
      }, 'sm');
      acts.append(applyBtn);
    }
    const dlLink = el('a', 'btn sm', '下载');
    dlLink.href = `/api/v1/certs/download?domain=${encodeURIComponent(c.domain)}`;
    dlLink.target = '_blank';
    const delBtn = button('删除', async () => {
      if (!await confirmAction('删除证书', `确认删除 ${c.domain} 的托管证书记录？`)) return;
      await busy(delBtn, async () => {
        try {
          await api(`/api/v1/certs/acme?domain=${encodeURIComponent(c.domain)}`, { method: 'DELETE' });
          ctx.toast(`已删除证书 ${c.domain}`);
          await ctx.reload();
        } catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'sm danger');
    acts.append(dlLink, delBtn);

    return [
      domWrap,
      srcBadge,
      c.issuer || '—',
      append(el('div'), el('div', '', c.not_after ? date(c.not_after) : '—'), daysBadge(c.days_left)),
      c.auto_renew ? badge('自动续签', 'good') : badge('手动管理', ''),
      c.apply_to_console ? badge('控制台 + 站点', 'info') : badge('站点证书', ''),
      acts,
    ];
  });

  stack.append(panel('HTTPS 证书管理', `共 ${items.length} 张站点/托管证书`, table(['关联域名', '证书来源', '签发机构', '有效期', '续签策略', '绑定用途', '操作'], rows, '暂无站点证书，点击右上角「+ 添加证书」免费申请或上传已有证书'), headerActions));

  // Console active HTTPS cert summary card
  if (consoleInfo) {
    stack.append(panel('当前控制台 HTTPS 证书状态', '更换证书后 2 秒内热加载生效，无需重启服务', append(el('div', 'panel-body'), definition([
      ['证书类型', consoleInfo.configured ? (consoleInfo.is_self_signed ? '自签 HTTPS 证书' : 'CA / 自定义证书') : '未配置'],
      ['证书主题', consoleInfo.subject || '—'],
      ['SAN 扩展', Array.isArray(consoleInfo.sans) && consoleInfo.sans.length ? consoleInfo.sans.join(', ') : '—'],
      ['有效期至', consoleInfo.not_after ? `${date(consoleInfo.not_after)}（剩余 ${number(consoleInfo.days_left)} 天）` : '—'],
      ['SHA-256 指纹', consoleInfo.sha256_fingerprint ? consoleInfo.sha256_fingerprint.slice(0, 32) + '…' : '—'],
      ['证书路径', consoleInfo.cert_file || '—'],
    ]))));
  }

  target.replaceChildren(stack);
}

/* ==================== 2) 流量防护 (17C.2 / 17C.3 / 17C.4) ==================== */
async function traffic(target, ctx) {
  const sitesData = await ctx.get('/api/v1/sites');
  if (!ctx.active()) return;
  const sites = Array.isArray(sitesData) ? sitesData : (sitesData?.sites || []);
  const siteID = ctx.params.get('site') || (sites[0]?.id || '');
  const stack = el('div', 'stack');
  if (!siteID) { target.replaceChildren(empty('暂无站点', '请先在站点管理中创建受保护站点。')); return; }

  const [wrRes, rlRes, rpRes] = await Promise.allSettled([
    ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/waiting-room`),
    ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/rate-limit/logs`),
    ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/replay-protection`),
  ]);
  if (!ctx.active()) return;

  // Site selector bar
  const sel = el('select');
  sites.forEach(s => { const o = el('option', '', `${s.name || s.id} (${s.id})`); o.value = s.id; o.selected = s.id === siteID; sel.append(o); });
  sel.addEventListener('change', () => ctx.navigate('traffic', { site: sel.value }));
  stack.append(panel('当前操作站点', '', append(el('div', 'panel-body'), sel)));

  // Waiting Room
  if (wrRes.status === 'fulfilled') {
    const cfg = wrRes.value.config || {}; const st = wrRes.value.stats || {};
    const wrLive = el('div');
    const renderWRStats = s => wrLive.replaceChildren(statGrid([
      ['当前在站', number(s.active_count), 'teal', '活跃会话'],
      ['当前排队', number(s.queued_count), 'amber', '等候队列'],
      ['累计放行', number(s.admitted_total), 'emerald', '已通过名额'],
      ['峰值在站', number(s.peak_active), 'sky', '历史最高并发'],
    ]));
    renderWRStats(st);
    const f = el('form', 'stack');
    const en = checkbox('启用等候室（并发名额排队削峰）', !!cfg.enabled);
    const maxA = field('允许同时在站用户数', String(cfg.max_active_sessions || 100), { type: 'number', min: 1 });
    const to = field('活跃超时时间（秒）', String(cfg.active_timeout_sec || 180), { type: 'number', min: 10 });
    const maxQ = field('最大排队容量', String(cfg.max_queue_size || 1000), { type: 'number', min: 1 });
    const save = submitButton('保存等候室配置');
    const drain = button('一键清空排队', async () => {
      if (!await confirmAction('清空等候室排队', '确认立即释放当前所有排队访客？')) return;
      await busy(drain, async () => {
        try { await api(`/api/v1/sites/${encodeURIComponent(siteID)}/waiting-room/drain`, { method: 'POST', body: { confirm: true } }); ctx.toast('排队已清空'); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'sm danger');
    append(f, wrLive, en.wrap, append(el('div', 'form-grid'), maxA.wrap, to.wrap, maxQ.wrap), append(el('div', 'form-actions'), drain, save));
    const wrTimer = setInterval(async () => {
      if (!ctx.active() || !wrLive.isConnected) { clearInterval(wrTimer); return; }
      try {
        const fresh = await ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/waiting-room`);
        if (ctx.active() && wrLive.isConnected && fresh?.stats) renderWRStats(fresh.stats);
      } catch {}
    }, 5000);
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(save, async () => {
        try {
          await api(`/api/v1/sites/${encodeURIComponent(siteID)}/waiting-room`, { method: 'PUT', body: { ...cfg, enabled: en.input.checked, max_active_sessions: Number(maxA.input.value), active_timeout_sec: Number(to.input.value), max_queue_size: Number(maxQ.input.value) } });
          ctx.toast('等候室配置已保存'); await ctx.reload();
        } catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel('等候室 (Waiting Room)', '', append(el('div', 'panel-body'), f)));
  }

  // Rate Limit Logs + One-click Unban
  if (rlRes.status === 'fulfilled') {
    const logs = rlRes.value.logs || rlRes.value.items || [];
    const unbanAll = button('一键解封全部限频 IP', async () => {
      if (!await confirmAction('一键解封', '确认解除当前站点所有限频封禁？')) return;
      await busy(unbanAll, async () => {
        try { await api(`/api/v1/sites/${encodeURIComponent(siteID)}/rate-limit/unban`, { method: 'POST', body: { all: true, confirm: true } }); ctx.toast('已解除全部限频封禁'); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'sm');
    const rows = logs.slice(0, 20).map(l => [l.ip || '—', l.rule_name || '—', l.action || '—', l.detail || '—', date(l.time)]);
    stack.append(panel('高级频率限制 / 单 URL CC 命中日志', `最近 ${logs.length} 条记录`, table(['IP', '规则', '动作', '详情', '时间'], rows, '暂无限频命中记录'), unbanAll));
  }

  // Replay Protection
  if (rpRes.status === 'fulfilled') {
    const cfg = rpRes.value.config || {}; const st = rpRes.value.stats || {};
    const rpLive = el('div');
    const renderRPStats = s => rpLive.replaceChildren(statGrid([
      ['已签发 Nonce', number(s.issued_total), 'teal', '一次性令牌'],
      ['有效消费', number(s.valid_total), 'emerald', '合法请求通过'],
      ['拦截重放', number(s.replay_total), 'rose', '重复提交阻断'],
      ['活跃 Nonce', number(s.active_nonces), 'sky', '有效期内'],
    ]));
    renderRPStats(st);
    const f = el('form', 'stack');
    const en = checkbox('启用请求防重放（一次性 Nonce）', !!cfg.enabled);
    const compat = field('缺失 Nonce 处理模式', cfg.compat_mode || 'observe', { choices: [['observe', '仅观察 (observe)'], ['challenge', '人机挑战 (challenge)'], ['allow', '放行 (allow)']] });
    const ttl = field('Nonce 有效期（秒）', String(cfg.nonce_ttl_sec || 300), { type: 'number', min: 10 });
    const save = submitButton('保存防重放配置');
    append(f, rpLive, en.wrap, append(el('div', 'form-grid'), compat.wrap, ttl.wrap), append(el('div', 'form-actions'), save));
    const rpTimer = setInterval(async () => {
      if (!ctx.active() || !rpLive.isConnected) { clearInterval(rpTimer); return; }
      try {
        const fresh = await ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/replay-protection`);
        if (ctx.active() && rpLive.isConnected && fresh?.stats) renderRPStats(fresh.stats);
      } catch {}
    }, 5000);
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(save, async () => {
        try {
          await api(`/api/v1/sites/${encodeURIComponent(siteID)}/replay-protection`, { method: 'PUT', body: { ...cfg, enabled: en.input.checked, compat_mode: compat.input.value, nonce_ttl_sec: Number(ttl.input.value) } });
          ctx.toast('防重放配置已保存'); await ctx.reload();
        } catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel('请求防重放 (Anti-Replay)', '', append(el('div', 'panel-body'), f)));
  }

  // Per-Site Quick Switches, 6 Restriction Tables, Content/PII Redaction & HW Drill Mode
  const guardsRes = await ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/guards`).catch(() => null);
  if (ctx.active() && guardsRes) {
    const g = guardsRes.guards || {};
    const hwActive = !!guardsRes.hw_active;
    const hwBtn = button(hwActive ? '退出护网只读模式' : '开启护网只读模式 (24h)', async () => {
      if (!hwActive && !await confirmAction('开启护网只读模式', '开启后该站点全部拦截规则将降级为只记录不阻断（默认 24 小时后自动恢复），确认开启？')) return;
      await busy(hwBtn, async () => {
        try {
          await api(`/api/v1/sites/${encodeURIComponent(siteID)}/hw-mode`, {
            method: 'POST',
            body: { enabled: !hwActive, ttl_hours: 24, reason: '控制台操作', confirm: true }
          });
          ctx.toast(hwActive ? '已退出护网只读模式' : '已开启护网只读模式（24 小时后自动恢复）');
          await ctx.reload();
        } catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, hwActive ? 'sm danger' : 'sm');

    const gf = el('form', 'stack');
    const sw = {
      deny_oversea: checkbox('禁国外访问', !!g.deny_oversea),
      deny_domestic: checkbox('禁国内访问', !!g.deny_domestic),
      fake_spider_check: checkbox('假蜘蛛反向校验', !!g.fake_spider_check),
      behind_cdn: checkbox('已接入 CDN（还原真实 IP）', !!g.behind_cdn),
      deny_idc: checkbox('禁 IDC 机房网段', !!g.deny_idc),
      smart_cc: checkbox('智能 CC 建议', !!g.smart_cc),
      cc_defense: checkbox('单站 CC 防御', !!g.cc_defense),
      crawler_defense: checkbox('恶意爬虫防护', !!g.crawler_defense),
      redact_pii: checkbox('响应体 PII 自动脱敏（手机号/身份证/银行卡/私钥）', !!g.redact_pii),
    };
    const swGrid = el('div', 'form-grid');
    Object.values(sw).forEach(c => swGrid.append(c.wrap));

    const csv = arr => Array.isArray(arr) ? arr.join(', ') : '';
    const parseCsv = v => v.split(',').map(x => x.trim()).filter(Boolean);
    const noexecInp = field('禁止执行脚本目录（白名单不可跳过，逗号分隔）', csv(g.noexec_prefixes), { placeholder: '/cache/, /config/, /runtime/' });
    const extInp = field('禁止下载扩展名（逗号分隔）', csv(g.denied_extensions), { placeholder: 'sql, bak, swp, env' });
    const urlInp = field('禁止访问路径前缀（逗号分隔）', csv(g.denied_urls), { placeholder: '/phpmyadmin, /admin-debug' });
    const upExtInp = field('禁止上传扩展名（逗号分隔）', csv(g.denied_upload_exts), { placeholder: 'php, jsp, asp, sh' });
    const kwInp = field('URL 关键词拦截（逗号分隔）', csv(g.url_keywords));
    const sensInp = field('响应敏感词替换（替换为 ***，逗号分隔）', csv(g.sensitive_words));
    const codeSel = field('默认拦截状态码', String(g.block_status_code || 403), {
      choices: [['403', '403 Forbidden'], ['404', '404 Not Found'], ['444', '444 直接断开'], ['503', '503 Service Unavailable'], ['200', '200 混淆返回']]
    });
    const saveG = submitButton('保存站点加固与限制表');
    append(gf,
      hwActive ? notice(`当前站点正处于护网只读模式，到期时间：${date(g.hw_mode?.expires_at)}`, 'warning') : null,
      swGrid,
      append(el('div', 'form-grid'), noexecInp.wrap, extInp.wrap, urlInp.wrap, upExtInp.wrap, kwInp.wrap, sensInp.wrap, codeSel.wrap),
      append(el('div', 'form-actions'), saveG)
    );
    gf.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(saveG, async () => {
        try {
          await api(`/api/v1/sites/${encodeURIComponent(siteID)}/guards`, {
            method: 'PUT',
            body: {
              ...g,
              deny_oversea: sw.deny_oversea.input.checked,
              deny_domestic: sw.deny_domestic.input.checked,
              fake_spider_check: sw.fake_spider_check.input.checked,
              behind_cdn: sw.behind_cdn.input.checked,
              deny_idc: sw.deny_idc.input.checked,
              smart_cc: sw.smart_cc.input.checked,
              cc_defense: sw.cc_defense.input.checked,
              crawler_defense: sw.crawler_defense.input.checked,
              redact_pii: sw.redact_pii.input.checked,
              noexec_prefixes: parseCsv(noexecInp.input.value),
              denied_extensions: parseCsv(extInp.input.value),
              denied_urls: parseCsv(urlInp.input.value),
              denied_upload_exts: parseCsv(upExtInp.input.value),
              url_keywords: parseCsv(kwInp.input.value),
              sensitive_words: parseCsv(sensInp.input.value),
              block_status_code: Number(codeSel.input.value) || 403,
            }
          });
          ctx.toast('站点加固与限制表配置已热生效');
          await ctx.reload();
        } catch (e) { formFeedback(gf, e); }
      });
    });
    stack.append(panel('站点快捷防护开关、路径限制表与响应脱敏', hwActive ? '护网只读模式运行中' : '按统一流水线顺序生效', append(el('div', 'panel-body'), gf), hwBtn));
  }

  target.replaceChildren(stack);
}

/* ==================== 3) 自定义规则（可视化 AND/OR 编排与沙箱） ==================== */
const CR_TYPES = [
  ['block', '拦截阻断 (block)'],
  ['blacklist', '加入黑名单 (blacklist)'],
  ['whitelist', '白名单放行 (whitelist)'],
  ['allow', '显式放行 (allow)'],
  ['penalty', '惩罚封禁 (penalty)'],
  ['challenge', '人机验证 (challenge)'],
  ['auth', '身份认证 (auth)'],
  ['redirect', '重定向 (redirect)'],
  ['log', '仅记录日志 (log)'],
];
const CR_TYPE_LABEL = Object.fromEntries(CR_TYPES.map(([k, v]) => [k, v.split(' ')[0]]));

const CR_FIELDS = [
  ['path', 'URL 路径'],
  ['host', 'Host 域名'],
  ['method', 'HTTP 方法'],
  ['ip', '源 IP / CIDR'],
  ['header', '请求头 Header'],
  ['query', 'GET 参数'],
  ['post', 'POST 参数'],
  ['cookie', 'Cookie'],
  ['body', '请求体 Body'],
  ['geo', '地理位置 Geo'],
  ['ja4', 'JA4 指纹'],
  ['site', '站点 ID'],
  ['session', '会话 Session'],
  ['time', '请求时间'],
];
const CR_KEY_FIELDS = new Set(['header', 'query', 'post', 'cookie']);

const CR_OPS = [
  ['eq', '等于'],
  ['neq', '不等于'],
  ['prefix', '前缀匹配'],
  ['contains', '包含'],
  ['not_contains', '不包含'],
  ['regex', '正则匹配'],
  ['exists', '存在'],
  ['not_exists', '不存在'],
  ['cidr', 'CIDR 网段'],
  ['in', '属于列表'],
  ['not_in', '不属于列表'],
  ['gt', '大于'],
  ['lt', '小于'],
  ['between', '区间'],
];
const CR_NO_VALUE_OPS = new Set(['exists', 'not_exists']);
const CR_LIST_OPS = new Set(['in', 'not_in']);

function summarizeRuleConditions(groups) {
  if (!Array.isArray(groups) || !groups.length) return '无条件';
  return groups.map(g => {
    const cs = (g.conditions || []).map(c => {
      const k = c.key ? `[${c.key}]` : '';
      const v = CR_NO_VALUE_OPS.has(c.op) ? '' : (Array.isArray(c.values) && c.values.length ? ` [${c.values.join(', ')}]` : ` "${c.value || ''}"`);
      return `${c.field}${k} ${c.op}${v}`;
    });
    return cs.length > 1 ? `(${cs.join(' AND ')})` : (cs[0] || '');
  }).filter(Boolean).join(' OR ');
}

function openCustomRuleModal(existingRule, allRules, sites, ctx) {
  const isEdit = !!existingRule;
  const draft = existingRule
    ? JSON.parse(JSON.stringify(existingRule))
    : {
        id: 'cr_' + Date.now().toString(36),
        name: '',
        enabled: true,
        observe_only: false,
        type: 'block',
        order: allRules.length + 1,
        status_code: 403,
        penalty_ttl_sec: 600,
        redirect_url: '',
        redirect_allowed_hosts: [],
        site_ids: [],
        remark: '',
        condition_groups: [{ conditions: [{ field: 'path', key: '', op: 'prefix', value: '/admin', ignore_case: false }] }],
      };
  if (!Array.isArray(draft.condition_groups) || !draft.condition_groups.length) {
    draft.condition_groups = [{ conditions: [{ field: 'path', key: '', op: 'prefix', value: '/', ignore_case: false }] }];
  }

  const dlg = el('dialog', 'modal');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', isEdit ? `编辑自定义规则 · ${draft.name}` : '新建全局自定义规则'), closeBtn);

  const form = el('form', 'modal-body stack');
  const nameInp = field('规则名称', draft.name || '', { required: true, maxLength: 64, placeholder: '例如：拦截非白名单访问 /admin 后台' });
  const typeSel = field('命中后执行动作', draft.type || 'block', { choices: CR_TYPES });
  const orderInp = field('匹配优先级（数字越小越先执行）', String(draft.order || allRules.length + 1), { type: 'number', min: 1, max: 9999 });
  const selectedSites = new Set(draft.site_ids || []);
  const siteBox = el('div', 'field full');
  siteBox.append(el('label', '', '适用站点范围（不勾选表示全局生效）'));
  const siteChecks = [];
  if (sites.length) {
    const row = el('div', 'row');
    sites.forEach(s => {
      const c = checkbox(`${s.name || s.id} (${s.id})`, selectedSites.has(s.id));
      siteChecks.push([s.id, c.input]);
      row.append(c.wrap);
    });
    siteBox.append(row);
  } else {
    siteBox.append(el('small', '', '当前暂无站点，规则将对全局生效'));
  }
  const remarkInp = field('规则备注（可选）', draft.remark || '', { full: true, placeholder: '说明本条规则的业务背景或变更原因' });

  // Dynamic action-specific parameters
  const statusSel = field('拦截响应状态码', String(draft.status_code || 403), {
    choices: [['403', '403 Forbidden'], ['404', '404 Not Found'], ['429', '429 Too Many Requests'], ['444', '444 直接断开'], ['503', '503 Service Unavailable']]
  });
  const ttlInp = field('惩罚封禁时长（秒，1–86400）', String(draft.penalty_ttl_sec || 600), { type: 'number', min: 1, max: 86400 });
  const redirInp = field('重定向目标地址', draft.redirect_url || '', { placeholder: '/blocked 或 https://example.com/notice' });
  const redirHostsInp = field('允许的外部跳转域名（逗号分隔，防开放重定向）', (draft.redirect_allowed_hosts || []).join(', '), { placeholder: '站内跳转可留空' });
  const actionExtra = el('div', 'form-grid');

  function syncActionExtra() {
    const t = typeSel.input.value;
    actionExtra.replaceChildren();
    if (t === 'block' || t === 'blacklist') {
      actionExtra.append(statusSel.wrap);
    } else if (t === 'penalty') {
      actionExtra.append(ttlInp.wrap, statusSel.wrap);
    } else if (t === 'redirect') {
      actionExtra.append(redirInp.wrap, redirHostsInp.wrap);
    }
    actionExtra.hidden = !actionExtra.childNodes.length;
  }
  typeSel.input.addEventListener('change', syncActionExtra);
  syncActionExtra();

  const enChk = checkbox('启用本条规则', draft.enabled !== false);
  const obsChk = checkbox('仅观察模式（命中只记日志不拦截，推荐新规则先灰度观察）', !!draft.observe_only);

  // Condition Groups Visual Editor (AND within group, OR between groups)
  const groupsWrap = el('div', 'stack');
  function renderGroups() {
    groupsWrap.replaceChildren();
    draft.condition_groups.forEach((grp, gIdx) => {
      if (gIdx > 0) groupsWrap.append(el('div', 'rule-or-divider', 'OR（满足以下任一组即可命中）'));
      const box = el('div', 'rule-group');
      const gHead = el('div', 'rule-group-head');
      const addCondBtn = button('+ 添加条件 (AND)', () => {
        grp.conditions.push({ field: 'header', key: 'User-Agent', op: 'contains', value: '', ignore_case: true });
        renderGroups();
      }, 'sm');
      const gActs = append(el('div', 'actions'), addCondBtn);
      if (draft.condition_groups.length > 1) {
        gActs.append(button('删除此组', () => { draft.condition_groups.splice(gIdx, 1); renderGroups(); }, 'sm danger'));
      }
      append(gHead, el('span', '', `条件组 #${gIdx + 1}（组内所有条件须同时满足 · AND）`), gActs);
      box.append(gHead);

      (grp.conditions || []).forEach((cond, cIdx) => {
        const row = el('div', 'rule-cond-row');

        const fSel = el('select');
        CR_FIELDS.forEach(([v, l]) => { const o = el('option', '', l); o.value = v; o.selected = cond.field === v; fSel.append(o); });

        const kInp = el('input');
        kInp.type = 'text';
        kInp.value = cond.key || '';
        kInp.placeholder = CR_KEY_FIELDS.has(cond.field) ? '参数/头名称' : '无需键名';
        kInp.disabled = !CR_KEY_FIELDS.has(cond.field);

        const oSel = el('select');
        CR_OPS.forEach(([v, l]) => { const o = el('option', '', l); o.value = v; o.selected = cond.op === v; oSel.append(o); });

        const vInp = el('input');
        vInp.type = 'text';
        vInp.value = CR_LIST_OPS.has(cond.op) ? (cond.values || []).join(', ') : (cond.value || '');
        vInp.placeholder = CR_NO_VALUE_OPS.has(cond.op) ? '无需填值' : (CR_LIST_OPS.has(cond.op) ? '多个值用逗号分隔' : '输入匹配值');
        vInp.disabled = CR_NO_VALUE_OPS.has(cond.op);

        const icLab = el('label', 'check');
        const icInp = el('input'); icInp.type = 'checkbox'; icInp.checked = !!cond.ignore_case;
        append(icLab, icInp, el('span', '', '忽略大小写'));

        const delCondBtn = button('×', () => {
          if (grp.conditions.length <= 1) return;
          grp.conditions.splice(cIdx, 1);
          renderGroups();
        }, 'sm danger');
        delCondBtn.disabled = grp.conditions.length <= 1;

        fSel.addEventListener('change', () => {
          cond.field = fSel.value;
          const needKey = CR_KEY_FIELDS.has(cond.field);
          kInp.disabled = !needKey;
          kInp.placeholder = needKey ? '参数/头名称' : '无需键名';
          if (!needKey) { cond.key = ''; kInp.value = ''; }
        });
        kInp.addEventListener('input', () => { cond.key = kInp.value; });
        oSel.addEventListener('change', () => {
          cond.op = oSel.value;
          vInp.disabled = CR_NO_VALUE_OPS.has(cond.op);
          vInp.placeholder = CR_NO_VALUE_OPS.has(cond.op) ? '无需填值' : (CR_LIST_OPS.has(cond.op) ? '多个值用逗号分隔' : '输入匹配值');
        });
        vInp.addEventListener('input', () => {
          if (CR_LIST_OPS.has(cond.op)) {
            cond.values = vInp.value.split(',').map(x => x.trim()).filter(Boolean);
            cond.value = '';
          } else {
            cond.value = vInp.value;
            cond.values = [];
          }
        });
        icInp.addEventListener('change', () => { cond.ignore_case = icInp.checked; });

        append(row, fSel, kInp, oSel, vInp, icLab, delCondBtn);
        box.append(row);
      });
      groupsWrap.append(box);
    });
  }
  renderGroups();

  const addOrBtn = button('+ 新增条件组 (OR)', () => {
    draft.condition_groups.push({ conditions: [{ field: 'path', key: '', op: 'prefix', value: '/', ignore_case: false }] });
    renderGroups();
  }, 'sm');

  const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
  const saveBtn = submitButton(isEdit ? '保存规则修改' : '创建并保存规则');

  append(form,
    append(el('div', 'form-grid'), nameInp.wrap, typeSel.wrap, orderInp.wrap, siteBox, remarkInp.wrap),
    actionExtra,
    append(el('div', 'row'), enChk.wrap, obsChk.wrap),
    append(el('div', 'stack'),
      append(el('div', 'row'), el('strong', '', '匹配条件编排（组内 AND · 组间 OR）'), el('span', 'spacer'), addOrBtn),
      groupsWrap
    ),
    append(el('div', 'form-actions'), cancelBtn, saveBtn)
  );

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!form.reportValidity()) return;
    const cleanedGroups = draft.condition_groups.map(g => ({
      conditions: (g.conditions || []).map(c => {
        const out = { field: c.field, op: c.op, ignore_case: !!c.ignore_case };
        if (CR_KEY_FIELDS.has(c.field) && c.key && c.key.trim()) out.key = c.key.trim();
        if (!CR_NO_VALUE_OPS.has(c.op)) {
          if (CR_LIST_OPS.has(c.op)) {
            const vals = Array.isArray(c.values) && c.values.length ? c.values : String(c.value || '').split(',').map(x => x.trim()).filter(Boolean);
            out.values = vals;
          } else {
            out.value = String(c.value || '').trim();
          }
        }
        return out;
      })
    }));

    const t = typeSel.input.value;
    const ruleObj = {
      id: draft.id,
      name: nameInp.input.value.trim(),
      enabled: enChk.input.checked,
      observe_only: obsChk.input.checked,
      type: t,
      order: Number(orderInp.input.value) || 1,
      site_ids: siteChecks.filter(([, inp]) => inp.checked).map(([id]) => id),
      remark: remarkInp.input.value.trim(),
      condition_groups: cleanedGroups,
    };
    if (t === 'block' || t === 'blacklist' || t === 'penalty') {
      ruleObj.status_code = Number(statusSel.input.value) || 403;
    }
    if (t === 'penalty') {
      ruleObj.penalty_ttl_sec = Number(ttlInp.input.value) || 600;
    }
    if (t === 'redirect') {
      ruleObj.redirect_url = redirInp.input.value.trim();
      ruleObj.redirect_allowed_hosts = redirHostsInp.input.value.split(',').map(x => x.trim()).filter(Boolean);
    }

    const next = isEdit
      ? allRules.map(r => (r.id === ruleObj.id ? ruleObj : r))
      : [...allRules, ruleObj];
    next.sort((a, b) => (a.order || 0) - (b.order || 0));

    await busy(saveBtn, async () => {
      try {
        await api('/api/v1/custom-rules', { method: 'PUT', body: { rules: next } });
        ctx.toast(isEdit ? '自定义规则已更新并热生效' : '新自定义规则已创建并热生效');
        dlg.close(); dlg.remove();
        await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });

  append(dlg, head, form);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

async function custom_rules(target, ctx) {
  const [crRes, penRes, sitesRes] = await Promise.allSettled([
    ctx.get('/api/v1/custom-rules'),
    ctx.get('/api/v1/custom-rules/penalties'),
    ctx.get('/api/v1/sites'),
  ]);
  if (!ctx.active()) return;
  const sites = sitesRes.status === 'fulfilled' ? (Array.isArray(sitesRes.value) ? sitesRes.value : (sitesRes.value?.sites || [])) : [];
  const stack = el('div', 'stack');

  if (crRes.status === 'fulfilled') {
    const rules = crRes.value.rules || [];
    const conflicts = crRes.value.conflicts || [];
    const hits = (crRes.value.stats && crRes.value.stats.hits_by_rule) || {};
    if (conflicts.length) stack.append(notice(`检测到 ${conflicts.length} 项规则冲突：${conflicts.map(c => c.summary).join('；')}`, 'warning'));

    const saveRulesList = async (next, msg) => {
      next.forEach((r, i) => { r.order = i + 1; });
      await api('/api/v1/custom-rules', { method: 'PUT', body: { rules: next } });
      ctx.toast(msg);
      await ctx.reload();
    };

    const addBtn = button('+ 新建全局自定义规则', () => openCustomRuleModal(null, rules, sites, ctx), 'sm primary');
    const rows = rules.map((r, idx) => {
      const upBtn = button('↑', async () => {
        if (idx === 0) return;
        const next = [...rules];
        [next[idx - 1], next[idx]] = [next[idx], next[idx - 1]];
        try { await saveRulesList(next, '规则顺序已上移'); } catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm');
      upBtn.disabled = idx === 0;

      const downBtn = button('↓', async () => {
        if (idx >= rules.length - 1) return;
        const next = [...rules];
        [next[idx], next[idx + 1]] = [next[idx + 1], next[idx]];
        try { await saveRulesList(next, '规则顺序已下移'); } catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm');
      downBtn.disabled = idx >= rules.length - 1;

      const editBtn = button('编辑', () => openCustomRuleModal(r, rules, sites, ctx), 'sm');
      const toggleBtn = button(r.enabled ? '停用' : '启用', async () => {
        const next = rules.map((item, i) => (i === idx ? { ...item, enabled: !item.enabled } : item));
        try { await saveRulesList(next, r.enabled ? '规则已停用' : '规则已启用'); } catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm');
      const delBtn = button('删除', async () => {
        if (!await confirmAction('删除自定义规则', `确认删除规则「${r.name}」？`)) return;
        const next = rules.filter((_, i) => i !== idx);
        try { await saveRulesList(next, '规则已删除'); } catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm danger');

      const actionTone = (r.type === 'whitelist' || r.type === 'allow') ? 'good' : (r.type === 'log' ? 'info' : 'warn');
      const actionBadges = append(el('div', 'actions'),
        badge(CR_TYPE_LABEL[r.type] || r.type, actionTone),
        r.observe_only ? badge('仅观察', 'info') : null
      );
      const nameCell = append(el('div'),
        el('strong', '', r.name),
        el('div', 'rule-summary', summarizeRuleConditions(r.condition_groups))
      );

      return [
        append(el('div', 'actions'), el('span', 'mono', String(r.order || idx + 1)), upBtn, downBtn),
        nameCell,
        actionBadges,
        number(hits[r.id] || 0),
        badge(r.enabled ? '启用' : '停用', r.enabled ? 'good' : ''),
        append(el('div', 'actions'), editBtn, toggleBtn, delBtn),
      ];
    });
    stack.append(panel('全局自定义规则列表', `共 ${rules.length} 条 · 支持多条件 AND/OR 编排与优先级排序`, table(['顺序', '规则名称与条件', '执行动作', '命中', '状态', '操作'], rows, '暂无全局自定义规则，点击右上角「+ 新建全局自定义规则」创建'), addBtn));
  }

  // Sandbox Test
  const sbForm = el('form', 'stack');
  const sbMethod = field('HTTP 方法', 'GET', { choices: [['GET', 'GET'], ['POST', 'POST'], ['PUT', 'PUT'], ['DELETE', 'DELETE']] });
  const sbHost = field('请求 Host', window.location.hostname || 'example.com');
  const sbPath = field('测试路径 Path', '/admin/login', { required: true });
  const sbIP = field('测试源 IP', '198.51.100.10');
  const sbHeaderKey = field('附加请求头名（可选）', '', { placeholder: '如 User-Agent 或 X-Debug' });
  const sbHeaderVal = field('附加请求头值（可选）', '', { placeholder: '如 curl/8.0' });
  const sbOut = el('div');
  const sbBtn = submitButton('运行无副作用沙箱测试');
  append(sbForm, append(el('div', 'form-grid'), sbMethod.wrap, sbHost.wrap, sbPath.wrap, sbIP.wrap, sbHeaderKey.wrap, sbHeaderVal.wrap), append(el('div', 'form-actions'), sbBtn), sbOut);
  sbForm.addEventListener('submit', async ev => {
    ev.preventDefault();
    await busy(sbBtn, async () => {
      try {
        const headers = {};
        if (sbHeaderKey.input.value.trim()) headers[sbHeaderKey.input.value.trim()] = sbHeaderVal.input.value;
        const res = await api('/api/v1/custom-rules/test', {
          method: 'POST',
          body: { method: sbMethod.input.value, host: sbHost.input.value.trim(), path: sbPath.input.value, client_ip: sbIP.input.value, headers }
        });
        const fd = res.final_decision || {};
        sbOut.replaceChildren(notice(fd.matched ? `沙箱命中规则「${fd.rule_name}」→ 预计动作：${CR_TYPE_LABEL[fd.type] || fd.type}${fd.observe_only ? '（仅观察）' : ''}` : '沙箱未命中任何自定义规则（放行进入后续检测）', fd.matched ? 'warning' : ''));
      } catch (e) { formFeedback(sbForm, e); }
    });
  });
  stack.append(panel('无副作用沙箱测试', '验证多条件匹配逻辑，不计入真实命中、不触发封禁', append(el('div', 'panel-body'), sbForm)));

  if (penRes.status === 'fulfilled') {
    const items = penRes.value.items || [];
    const rows = items.map(p => [p.ip, p.site_id || '全局', p.rule_name, number(p.hit_count), date(p.expires_at), button('解封', async () => {
      try { await api('/api/v1/custom-rules/penalties/unban', { method: 'POST', body: { key: p.key } }); ctx.toast('已解封'); await ctx.reload(); }
      catch (e) { ctx.toast(e.message, 'error'); }
    }, 'sm')]);
    stack.append(panel('当前生效惩罚列表', `共 ${items.length} 条`, table(['IP / IPv6 /64', '站点', '触发规则', '命中', '到期时间', '操作'], rows, '暂无生效惩罚')));
  }
  target.replaceChildren(stack);
}

/* ==================== 4) IP 组与恶意 JA4 情报 ==================== */
function openIPGroupModal(existing, allGroups, ctx) {
  const isEdit = !!existing;
  const dlg = el('dialog', 'modal');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', isEdit ? `编辑 IP 组 · ${existing.name}` : '新建自定义 IP 组'), closeBtn);

  const form = el('form', 'modal-body stack');
  const idInp = field('IP 组标识 ID', existing?.id || ('custom_grp_' + Date.now().toString(36)), { required: true, readOnly: isEdit, placeholder: 'custom_grp_1' });
  const nameInp = field('IP 组名称', existing?.name || '', { required: true, placeholder: '例如：办公网出口白名单' });
  const kindSel = field('组类型', existing?.kind || 'custom', { choices: [['custom', '自定义 IP 组 (custom)']] });
  const descInp = field('描述备注（可选）', existing?.description || '', { placeholder: '说明用途与来源' });
  const entriesInp = field('IP / CIDR 条目（每行一条或逗号分隔）', (existing?.entries || []).join('\n'), {
    multiline: true, rows: 6, full: true, mono: true, required: true,
    placeholder: '198.51.100.0/24\n203.0.113.10\n2001:db8::/32'
  });
  const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
  const saveBtn = submitButton(isEdit ? '保存 IP 组' : '创建 IP 组');
  append(form, append(el('div', 'form-grid'), idInp.wrap, nameInp.wrap, kindSel.wrap, descInp.wrap, entriesInp.wrap), append(el('div', 'form-actions'), cancelBtn, saveBtn));

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!form.reportValidity()) return;
    const entries = entriesInp.input.value.split(/[\n,]+/).map(x => x.trim()).filter(Boolean);
    if (!entries.length) { formFeedback(form, new Error('请至少填写一条有效 IP 或 CIDR')); return; }
    const item = {
      id: idInp.input.value.trim(),
      name: nameInp.input.value.trim(),
      kind: kindSel.input.value,
      description: descInp.input.value.trim(),
      entries,
    };
    const custom = allGroups.filter(g => !g.read_only && g.kind !== 'builtin');
    const next = isEdit ? custom.map(g => (g.id === item.id ? item : g)) : [...custom, item];
    await busy(saveBtn, async () => {
      try {
        await api('/api/v1/ip-groups', { method: 'PUT', body: { groups: next } });
        ctx.toast(isEdit ? 'IP 组已更新' : '新 IP 组已创建');
        dlg.close(); dlg.remove();
        await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });

  append(dlg, head, form);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

async function ip_groups(target, ctx) {
  const [gRes, pRes] = await Promise.allSettled([ctx.get('/api/v1/ip-groups'), ctx.get('/api/v1/acl-policy')]);
  if (!ctx.active()) return;
  const groups = gRes.status === 'fulfilled' ? (gRes.value.groups || []) : [];
  const stack = el('div', 'stack');

  if (pRes.status === 'fulfilled') {
    const pol = pRes.value.policy || {};
    const f = el('form', 'stack');
    const prio = field('黑白名单优先级', pol.priority || 'whitelist_first', { choices: [['whitelist_first', '白名单优先（默认）'], ['blacklist_first', '黑名单优先']] });
    const ja4 = field('恶意 JA4 指纹情报动作', pol.malicious_ja4_mode || 'observe', { choices: [['observe', '仅观察（默认）'], ['block', '拦截阻断'], ['off', '关闭']] });

    const wSet = new Set(pol.whitelist_group_ids || []);
    const bSet = new Set(pol.blacklist_group_ids || []);
    const wBox = el('div', 'field');
    wBox.append(el('label', '', '绑定白名单 IP 组（勾选生效）'));
    const bBox = el('div', 'field');
    bBox.append(el('label', '', '绑定黑名单 IP 组（勾选生效）'));
    const wChecks = []; const bChecks = [];
    groups.forEach(g => {
      const wc = checkbox(`${g.name} (${g.id})`, wSet.has(g.id));
      wChecks.push([g.id, wc.input]); wBox.append(wc.wrap);
      const bc = checkbox(`${g.name} (${g.id})`, bSet.has(g.id));
      bChecks.push([g.id, bc.input]); bBox.append(bc.wrap);
    });

    const save = submitButton('保存 ACL 与 JA4 策略');
    append(f, append(el('div', 'form-grid'), prio.wrap, ja4.wrap, wBox, bBox), append(el('div', 'form-actions'), save));
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(save, async () => {
        try {
          await api('/api/v1/acl-policy', {
            method: 'PUT',
            body: {
              priority: prio.input.value,
              malicious_ja4_mode: ja4.input.value,
              whitelist_group_ids: wChecks.filter(([, inp]) => inp.checked).map(([id]) => id),
              blacklist_group_ids: bChecks.filter(([, inp]) => inp.checked).map(([id]) => id),
            }
          });
          ctx.toast('ACL 与 JA4 策略已更新'); await ctx.reload();
        } catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel('黑白优先级与恶意 JA4 指纹情报', '', append(el('div', 'panel-body'), f)));
  }

  if (gRes.status === 'fulfilled') {
    const addBtn = button('+ 新建自定义 IP 组', () => openIPGroupModal(null, groups, ctx), 'sm primary');
    const rows = groups.map(g => {
      const isBuiltin = g.read_only || g.kind === 'builtin';
      const acts = isBuiltin ? el('span', 'small', '内置不可删') : append(el('div', 'actions'),
        button('编辑', () => openIPGroupModal(g, groups, ctx), 'sm'),
        button('删除', async () => {
          if (!await confirmAction('删除 IP 组', `确认删除自定义 IP 组「${g.name}」？`)) return;
          const next = groups.filter(x => !x.read_only && x.kind !== 'builtin' && x.id !== g.id);
          try { await api('/api/v1/ip-groups', { method: 'PUT', body: { groups: next } }); ctx.toast('IP 组已删除'); await ctx.reload(); }
          catch (e) { ctx.toast(e.message, 'error'); }
        }, 'sm danger')
      );
      return [el('span', 'mono', g.id), g.name, badge(isBuiltin ? '内置' : '自定义', isBuiltin ? 'info' : 'good'), `${(g.entries || []).length} 条`, acts];
    });
    stack.append(panel('IP 组列表', `共 ${groups.length} 组`, table(['ID', '名称', '类型', '条目', '操作'], rows, '暂无 IP 组'), addBtn));
  }
  target.replaceChildren(stack);
}

/* ==================== 5) 站点认证与统一 SSO ==================== */
async function site_auth(target, ctx) {
  const [sitesData, apRes] = await Promise.allSettled([ctx.get('/api/v1/sites'), ctx.get('/api/v1/site-auth/approvals')]);
  if (!ctx.active()) return;
  const sites = sitesData.status === 'fulfilled' ? (Array.isArray(sitesData.value) ? sitesData.value : (sitesData.value?.sites || [])) : [];
  const stack = el('div', 'stack');
  if (sites.length) {
    const siteID = ctx.params.get('site') || sites[0].id;
    const authData = await ctx.get(`/api/v1/sites/${encodeURIComponent(siteID)}/auth`);
    if (!ctx.active()) return;
    const cfg = authData.config || {};
    const f = el('form', 'stack');
    const en = checkbox('启用站点访问认证（口令保护）', !!cfg.enabled);
    const sso = checkbox('加入统一认证 SSO（一次登录全站通行）', !!cfg.use_unified_sso);
    const req = checkbox('允许访客自助提交授权申请', !!cfg.allow_access_request);
    const mode = field('触发模式', cfg.mode || 'all', { choices: [['all', '全站启用'], ['conditional', '仅指定路径前缀'], ['skip_conditional', '指定前缀加白跳过']] });
    const title = field('登录页标题', cfg.login_title || '站点身份认证');
    const save = submitButton('保存站点认证配置');
    append(f, en.wrap, sso.wrap, req.wrap, append(el('div', 'form-grid'), mode.wrap, title.wrap), append(el('div', 'form-actions'), save));
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(save, async () => {
        try {
          await api(`/api/v1/sites/${encodeURIComponent(siteID)}/auth`, { method: 'PUT', body: { ...cfg, enabled: en.input.checked, use_unified_sso: sso.input.checked, allow_access_request: req.input.checked, mode: mode.input.value, login_title: title.input.value.trim() } });
          ctx.toast('站点认证配置已保存'); await ctx.reload();
        } catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel(`站点认证配置（${siteID}）`, '', append(el('div', 'panel-body'), f)));
  }
  if (apRes.status === 'fulfilled') {
    const items = apRes.value.items || [];
    const rows = items.map(a => [a.id, a.site_id, a.username, a.reason, a.status, a.status === 'pending' ? button('通过', async () => {
      try { await api('/api/v1/site-auth/approvals/decide', { method: 'POST', body: { id: a.id, approve: true, note: '控制台审批通过' } }); ctx.toast('已批准'); await ctx.reload(); }
      catch (e) { ctx.toast(e.message, 'error'); }
    }, 'sm') : '—']);
    stack.append(panel('访客访问授权审批列表', `共 ${items.length} 条`, table(['单号', '站点', '申请人', '理由', '状态', '操作'], rows, '暂无审批申请')));
  }
  target.replaceChildren(stack);
}

/* ==================== 6) 运维治理（多渠道告警 / Syslog / 数据保留） ==================== */
async function ops(target, ctx) {
  const [chRes, sysRes, retRes] = await Promise.allSettled([
    ctx.get('/api/v1/system/notify-channels'),
    ctx.get('/api/v1/system/syslog'),
    ctx.get('/api/v1/system/retention'),
  ]);
  if (!ctx.active()) return;
  const stack = el('div', 'stack');

  if (chRes.status === 'fulfilled') {
    const ch = chRes.value.channels || {};
    const rules = ch.rules || [];
    const evLabels = {
      attack: '攻击拦截告警',
      rate_limit: '频率限制 / CC 触发',
      challenge: '人机挑战异常',
      acl: 'ACL / IP 组命中',
      waiting_room: '等候室排队过载',
      site_auth: '站点认证与授权审批',
      tamper: '网页防篡改异常',
      system: '系统证书 / 节点异常',
    };
    const f = el('form', 'stack');
    const en = checkbox('启用多渠道即时告警通知（支持飞书 / 钉钉 / 企业微信）', !!ch.enabled);
    const fsInp = field('飞书群机器人 Webhook URL', ch.feishu_webhook || '', { placeholder: 'https://open.feishu.cn/open-apis/bot/v2/hook/...' });
    const dtInp = field('钉钉群机器人 Webhook URL', ch.dingtalk_webhook || '', { placeholder: 'https://oapi.dingtalk.com/robot/send?access_token=...' });
    const wcInp = field('企业微信机器人 Webhook URL', ch.wecom_webhook || '', { placeholder: 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=...' });
    const pxInp = field('外发 HTTP/HTTPS 代理地址（可选）', ch.proxy_url || '', { placeholder: 'http://proxy.internal:3128' });

    const ruleCtrls = [];
    const ruleRows = rules.map(r => {
      const c = checkbox(evLabels[r.event_type] || r.event_type, !!r.enabled);
      const sel = el('select');
      [['0', '立即通知'], ['10', '每 10 分钟聚合'], ['60', '每 60 分钟聚合'], ['120', '每 120 分钟聚合']].forEach(([v, l]) => {
        const o = el('option', '', l); o.value = v; o.selected = String(r.interval_min || 0) === v; sel.append(o);
      });
      ruleCtrls.push({ event_type: r.event_type, chk: c.input, sel });
      return [c.wrap, el('code', '', r.event_type), sel];
    });
    const saveCh = submitButton('保存多渠道告警通知策略');
    append(f,
      en.wrap,
      append(el('div', 'form-grid'), fsInp.wrap, dtInp.wrap, wcInp.wrap, pxInp.wrap),
      table(['事件类型', '事件标识', '通知聚合频率'], ruleRows, '无事件类型'),
      append(el('div', 'form-actions'), saveCh)
    );
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(saveCh, async () => {
        try {
          await api('/api/v1/system/notify-channels', {
            method: 'PUT',
            body: {
              channels: {
                enabled: en.input.checked,
                feishu_webhook: fsInp.input.value.trim(),
                dingtalk_webhook: dtInp.input.value.trim(),
                wecom_webhook: wcInp.input.value.trim(),
                proxy_url: pxInp.input.value.trim(),
                rules: ruleCtrls.map(rc => ({ event_type: rc.event_type, enabled: rc.chk.checked, interval_min: Number(rc.sel.value) || 0 })),
              }
            }
          });
          ctx.toast('多渠道告警通知配置已保存');
          await ctx.reload();
        } catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel('多渠道告警通知（飞书 / 钉钉 / 企业微信）', '支持 8 类安全事件分频率聚合推送与外发代理', append(el('div', 'panel-body'), f)));
  }

  if (sysRes.status === 'fulfilled') {
    const cfg = sysRes.value.config || {};
    const f = el('form', 'stack');
    const en = checkbox('启用 Syslog RFC5424 告警外发（强制不含 Body 字段）', !!cfg.enabled);
    const net = field('传输协议', cfg.network || 'udp', { choices: [['udp', 'UDP'], ['tcp', 'TCP']] });
    const addr = field('接收端地址 (host:port)', cfg.address || '', { placeholder: '127.0.0.1:514' });
    const fmt = field('日志格式', cfg.format || 'cef', { choices: [['cef', 'CEF'], ['json', 'JSON']] });
    const save = submitButton('保存 Syslog 设置');
    append(f, en.wrap, append(el('div', 'form-grid'), net.wrap, addr.wrap, fmt.wrap), append(el('div', 'form-actions'), save));
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(save, async () => {
        try { await api('/api/v1/system/syslog', { method: 'PUT', body: { enabled: en.input.checked, network: net.input.value, address: addr.input.value.trim(), format: fmt.input.value } }); ctx.toast('Syslog 配置已保存'); await ctx.reload(); }
        catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel('Syslog 外发设置', '', append(el('div', 'panel-body'), f)));
  }

  if (retRes.status === 'fulfilled') {
    const ret = retRes.value.retention || {};
    const f = el('form', 'stack');
    const acc = field('访问日志保留天数（网安法下限 ≥180）', String(ret.access_log_days || 180), { type: 'number', min: 180 });
    const aud = field('审计日志保留天数（合规下限 ≥1095）', String(ret.audit_log_days || 1095), { type: 'number', min: 1095 });
    const warn = field('磁盘预警水位 (%)', String(ret.disk_warn_pct || 80), { type: 'number', min: 50, max: 95 });
    const save = submitButton('保存数据保留策略');
    append(f, append(el('div', 'form-grid'), acc.wrap, aud.wrap, warn.wrap), append(el('div', 'form-actions'), save));
    f.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(save, async () => {
        try { await api('/api/v1/system/retention', { method: 'PUT', body: { retention: { access_log_days: Number(acc.input.value), audit_log_days: Number(aud.input.value), disk_warn_pct: Number(warn.input.value) } } }); ctx.toast('数据保留策略已保存'); await ctx.reload(); }
        catch (e) { formFeedback(f, e); }
      });
    });
    stack.append(panel('数据保留与合规基线', '', append(el('div', 'panel-body'), f)));
  }
  target.replaceChildren(stack);
}

/* ==================== 7) 语义分析 15 大模块 + 6 套预置模板 ==================== */
async function semantic(target, ctx) {
  const data = await ctx.get('/api/v1/semantic-modules');
  if (!ctx.active()) return;
  const stack = el('div', 'stack');

  const presetLabels = { default: '默认平衡', finance: '金融严格', internet: '互联网平衡', observe: '全量观察', high_defense: '高防模式', high_perf: '高性能模式' };
  const tplBar = el('div', 'actions');
  (data.presets || []).forEach(p => {
    const b = button(presetLabels[p] || p, async () => {
      if (!await confirmAction('切换预置策略模板', `确认切换语义分析为「${presetLabels[p] || p}」模板？`)) return;
      await busy(b, async () => {
        try { await api('/api/v1/semantic-modules', { method: 'PUT', body: { template: p } }); ctx.toast(`已切换至「${presetLabels[p] || p}」模板并热生效`); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, data.template === p ? 'sm primary' : 'sm');
    tplBar.append(b);
  });
  stack.append(panel('预置防护策略模板', `当前生效模板：${presetLabels[data.template] || data.template}`, append(el('div', 'panel-body'), tplBar)));

  const form = el('form', 'stack');
  const mods = data.modules || [];
  const controls = {};
  const rows = mods.map(m => {
    const mSel = el('select');
    [['block', '拦截 (block)'], ['observe', '仅观察 (observe)'], ['off', '关闭 (off)']].forEach(([v, l]) => { const o = el('option', '', l); o.value = v; o.selected = m.mode === v; mSel.append(o); });
    const lSel = el('select');
    [['low', '低 (高置信)'], ['medium', '中 (默认)'], ['high', '高 (严格)']].forEach(([v, l]) => { const o = el('option', '', l); o.value = v; o.selected = m.level === v; lSel.append(o); });
    controls[m.id] = { mSel, lSel };
    return [el('strong', '', m.name), el('code', '', m.id), mSel, lSel];
  });
  const save = submitButton('保存 15 项语义模块配置');
  append(form, table(['攻击检测模块', '模块标识', '防护动作', '灵敏度等级'], rows, '无模块'), append(el('div', 'form-actions'), save));
  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    const out = {};
    Object.entries(controls).forEach(([id, c]) => { out[id] = { mode: c.mSel.value, level: c.lSel.value }; });
    await busy(save, async () => {
      try { await api('/api/v1/semantic-modules', { method: 'PUT', body: { template: data.template, modules: out } }); ctx.toast('15 项语义分析模块配置已保存并热生效'); await ctx.reload(); }
      catch (e) { formFeedback(form, e); }
    });
  });
  stack.append(panel('15 大语义分析模块逐项配置', '修改后即时热生效，不重启网关', append(el('div', 'panel-body'), form)));
  target.replaceChildren(stack);
}

/* ==================== 8) 权威开源规则订阅中心与自动合并 ==================== */
async function feedhub(target, ctx) {
  const sum = await ctx.get('/api/v1/feedhub');
  if (!ctx.active()) return;
  const stack = el('div', 'stack');

  const syncBtn = button('立即同步全部权威开源源并合并', async () => {
    await busy(syncBtn, async () => {
      try {
        await api('/api/v1/feedhub/sync', { method: 'POST', body: {} });
        ctx.toast('全部权威开源情报与规则已同步并自动去重合并！');
        await ctx.reload();
      } catch (e) { ctx.toast(e.message, 'error'); }
    });
  }, 'primary');

  stack.append(panel('已合并开源威胁情报与规则总览', `最近合并时间：${sum.last_merge_at || '等待首次同步'}`, append(el('div', 'panel-body'), statGrid([
    ['合并恶意 IP', number(sum.merged_ips), 'rose', '全网黑名单 IP'],
    ['合并恶意网段 CIDR', number(sum.merged_cidrs), 'rose', '高危网段拦截'],
    ['合并恶意 URL 域名', number(sum.merged_url_hosts), 'amber', '恶意域特征'],
    ['合并规则特征', number(sum.merged_signatures), 'teal', 'CRS / ET Open'],
    ['CISA KEV 漏洞数', number(sum.kev_count), 'sky', '已知在野利用'],
    ['累计命中', number(sum.total_matches), 'emerald', '拦截与观察累计'],
    ['异常 / STALE 源', number(sum.stale_sources), sum.stale_sources > 0 ? 'amber' : 'emerald', sum.stale_sources > 0 ? '请检查源连通性' : '全部健康'],
  ])), syncBtn));

  const cfg = sum.config || {};
  const f = el('form', 'stack');
  const autoChk = checkbox('开启后台定时自动更新与自动合并（推荐）', !!cfg.auto_update, '每 30 分钟按各源周期自动条件拉取（ETag），失败保留旧快照并标 STALE。');
  const actSel = field('合并后默认处置动作', cfg.merge_action || 'observe', { choices: [['observe', '仅观察记录 (observe，默认保守)'], ['block', '命中直接拦截 (block，返回 403)']] });
  const saveCfg = submitButton('保存自动更新策略');
  append(f, autoChk.wrap, actSel.wrap, append(el('div', 'form-actions'), saveCfg));
  f.addEventListener('submit', async ev => {
    ev.preventDefault();
    await busy(saveCfg, async () => {
      try { await api('/api/v1/feedhub/config', { method: 'PUT', body: { auto_update: autoChk.input.checked, merge_action: actSel.input.value } }); ctx.toast('开源订阅策略已更新'); await ctx.reload(); }
      catch (e) { formFeedback(f, e); }
    });
  });
  stack.append(panel('自动更新与合并策略', '', append(el('div', 'panel-body'), f)));

  const rows = (sum.sources || []).map(s => {
    const toggle = button(s.enabled ? '停用' : '启用', async () => {
      try { await api('/api/v1/feedhub/config', { method: 'PUT', body: { auto_update: !!cfg.auto_update, merge_action: cfg.merge_action || 'observe', enabled_map: { [s.id]: !s.enabled } } }); ctx.toast('源状态已更新'); await ctx.reload(); }
      catch (e) { ctx.toast(e.message, 'error'); }
    }, 'sm');
    const stCls = s.status === 'active' ? 'good' : (s.status === 'stale' || s.status === 'error' ? 'warn' : '');
    return [
      append(el('div'), el('strong', '', s.name), el('div', 'sub', `${s.id} · ${s.license}`)),
      s.kind,
      badge(s.status || 'idle', stCls),
      number(s.entries),
      s.last_sync_at ? date(s.last_sync_at) : '待同步',
      toggle,
    ];
  });
  stack.append(panel(`全球权威开源威胁情报与规则库（共 ${rows.length} 大源）`, '全免费许可源，并发条件拉取、支持 Suricata → WAF 自动翻译与全局去重合并', table(['情报 / 规则源', '类型', '状态', '有效条目', '最近同步', '操作'], rows, '无源')));
  target.replaceChildren(stack);
}

/* ==================== 9) 流量分析与安全态势大屏 (17C.12 / 17C.13) ==================== */
async function analytics(target, ctx) {
  const [ovRes, shRes] = await Promise.allSettled([ctx.get('/api/v1/analytics/overview'), ctx.get('/api/v1/bigscreen/shares')]);
  if (!ctx.active()) return;
  const stack = el('div', 'stack');

  if (ovRes.status === 'fulfilled') {
    const liveStatsBox = el('div', 'panel-body');
    const renderAnalyticsStats = d => {
      liveStatsBox.replaceChildren(statGrid([
        ['总请求次数', number(d.requests_total), 'teal', '累计网关处理请求'],
        ['实时 QPS', number(d.qps_5s, 2), 'sky', '5 秒滑动窗口'],
        ['页面访问量 (PV)', number(d.pv_total), 'teal', '总页面浏览'],
        ['独立访客 (UV)', number(d.uv_total), 'sky', '访客去重统计'],
        ['独立 IP', number(d.unique_ips), 'emerald', '来源地址去重'],
        ['主动拦截总数', number(d.blocked_total), 'rose', '安全策略阻断'],
        ['攻击 IP', number(d.attack_ips), 'rose', '恶意来源去重'],
        ['上游 4xx 错误率', `${number(d.err_4xx_rate, 2)}%`, 'amber', '源站客户端错误'],
        ['WAF 4xx 拦截率', `${number(d.block_4xx_rate, 2)}%`, 'rose', '防护阻断占比'],
        ['5xx 错误率', `${number(d.err_5xx_rate, 2)}%`, 'amber', '服务端异常占比'],
      ]));
    };
    const d = ovRes.value;
    renderAnalyticsStats(d);
    stack.append(panel('实时流量与拦截统计', '每 5 秒自动刷新', liveStatsBox, badge('实时更新中 · 5s', 'good', true)));
    const aTimer = setInterval(async () => {
      if (!ctx.active() || !liveStatsBox.isConnected) { clearInterval(aTimer); return; }
      try {
        const fresh = await ctx.get('/api/v1/analytics/overview');
        if (ctx.active() && liveStatsBox.isConnected && fresh) renderAnalyticsStats(fresh);
      } catch {}
    }, 5000);
    const uriRows = (d.top_uris || []).map(x => [x.key, number(x.count)]);
    const cliRows = (d.top_clients || []).map(x => [x.key, number(x.count)]);
    stack.append(panel('受访页面 TOP 榜', '', table(['URI 路径', '访问次数'], uriRows, '暂无流量')));
    stack.append(panel('客户端 / 浏览器分布', '', table(['客户端类型', '请求次数'], cliRows, '暂无数据')));
  }

  if (shRes.status === 'fulfilled') {
    const items = shRes.value.items || [];
    const createBtn = button('+ 生成只读大屏分享链接', () => {
      const dlg = el('dialog', 'modal confirm');
      const head = el('div', 'modal-head');
      const closeBtn = el('button', 'modal-close', '×');
      closeBtn.type = 'button';
      closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
      append(head, el('h2', '', '生成安全态势大屏只读分享链接'), closeBtn);
      const form = el('form', 'modal-body stack');
      const labInp = field('链接备注标签', '安全态势大屏', { required: true });
      const ttlSel = field('链接有效期', '24', {
        choices: [['1', '1 小时'], ['6', '6 小时'], ['24', '24 小时（推荐）'], ['168', '7 天'], ['720', '30 天']]
      });
      const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
      const goBtn = submitButton('立即生成');
      append(form, labInp.wrap, ttlSel.wrap, append(el('div', 'form-actions'), cancelBtn, goBtn));
      form.addEventListener('submit', async ev => {
        ev.preventDefault();
        await busy(goBtn, async () => {
          try {
            const sl = await api('/api/v1/bigscreen/shares', { method: 'POST', body: { label: labInp.input.value.trim() || '安全态势大屏', ttl_hours: Number(ttlSel.input.value) || 24 } });
            const fullURL = `${window.location.origin}/bigscreen?token=${encodeURIComponent(sl.token)}`;
            dlg.close(); dlg.remove();
            const openBtn = el('a', 'btn sm', '打开大屏');
            openBtn.href = fullURL; openBtn.target = '_blank';
            showCopyModal('大屏只读分享链接已生成', '分享链接（IP 已自动脱敏，到期自动失效）', fullURL, openBtn);
            await ctx.reload();
          } catch (e) { formFeedback(form, e); }
        });
      });
      append(dlg, head, form);
      document.body.append(dlg);
      dlg.showModal();
      dlg.addEventListener('cancel', () => dlg.remove());
    }, 'sm primary');
    const rows = items.map(s => {
      const openLink = el('a', 'btn sm', '打开大屏');
      openLink.href = `/bigscreen?token=${encodeURIComponent(s.token)}`;
      openLink.target = '_blank';
      const rev = button('撤销', async () => {
        try { await api(`/api/v1/bigscreen/shares?id=${encodeURIComponent(s.id)}`, { method: 'DELETE' }); ctx.toast('分享链接已撤销'); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm danger');
      return [s.id, s.label, date(s.expires_at), badge(s.revoked ? '已撤销' : '有效', s.revoked ? '' : 'good'), s.revoked ? '—' : append(el('div', 'actions'), openLink, rev)];
    });
    stack.append(panel('安全态势大屏只读分享链接', `共 ${items.length} 条`, table(['ID', '标签', '过期时间', '状态', '操作'], rows, '尚未生成大屏分享链接'), createBtn));
  }
  target.replaceChildren(stack);
}

/* ==================== 10) 一键自检、上游 502 诊断、配置导出、Token 与 Swagger ==================== */
async function tools(target, ctx) {
  const sitesData = await ctx.get('/api/v1/sites').catch(() => []);
  if (!ctx.active()) return;
  const sites = Array.isArray(sitesData) ? sitesData : (sitesData?.sites || []);
  const stack = el('div', 'stack');

  // 1) One-click Self-Test (17B.13)
  const stOut = el('div', 'stack');
  const stBtn = button('一键模拟攻击自检', async () => {
    await busy(stBtn, async () => {
      try {
        const res = await api('/api/v1/system/self-test', { method: 'POST', body: {} });
        const rows = (res.items || []).map(it => [it.name, it.module, badge(it.passed ? '通过' : '未命中', it.passed ? 'good' : 'warn'), it.action, it.evidence || '—']);
        stOut.replaceChildren(
          notice(res.passed_all ? '全部 5 项无害攻击探针均已成功检出，检测链路工作正常！' : '部分检测项未命中（可能被手动关闭），请检查语义分析配置。', res.passed_all ? '' : 'warning'),
          table(['自检项目', '模块', '结果', '动作', '命中依据'], rows, '')
        );
      } catch (e) { ctx.toast(e.message, 'error'); }
    });
  }, 'primary');
  stack.append(panel('一键模拟攻击自检', '发送无害测试探针验证 SQLi / XSS / 路径遍历 / CRLF / 表达式注入检测链路', append(el('div', 'panel-body stack'), stOut), stBtn));

  // 2) Upstream 502 Diagnosis (A14)
  if (sites.length) {
    const diagOut = el('div');
    const sel = el('select');
    sites.forEach(s => { const o = el('option', '', `${s.name || s.id} → ${s.upstream}`); o.value = s.id; sel.append(o); });
    const dBtn = button('诊断上游连通性', async () => {
      await busy(dBtn, async () => {
        try {
          const r = await api(`/api/v1/sites/${encodeURIComponent(sel.value)}/diagnose`, { method: 'POST', body: {} });
          diagOut.replaceChildren(notice(`${r.reachable ? '[正常]' : '[异常]'} 上游 ${r.upstream} · TCP ${r.tcp_ms}ms · HTTP ${r.http_status || '-'} · ${r.advice}`, r.reachable ? '' : 'error'));
        } catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'sm primary');
    stack.append(panel('上游连通性与 502 诊断', '主动探测源站 TCP/HTTP 响应与延迟', append(el('div', 'panel-body stack'), append(el('div', 'actions'), sel, dBtn), diagOut)));
  }

  // 3) OpenAPI Swagger + Config Export / Import / Reset + API Token Rotate
  const actBar = el('div', 'actions');
  const swLink = el('a', 'btn sm', '打开 OpenAPI / Swagger 文档');
  swLink.href = '/swagger/index.html';
  swLink.target = '_blank';
  const expBtn = button('导出脱敏配置 JSON', async () => {
    try {
      const data = await api('/api/v1/system/config-export');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const a = el('a'); a.href = URL.createObjectURL(blob); a.download = 'fbi-waf-config-export.json'; a.click();
      ctx.toast(`已导出脱敏配置（SHA-256: ${(data.sha256 || '').slice(0, 12)}…）`);
    } catch (e) { ctx.toast(e.message, 'error'); }
  }, 'sm');
  const impBtn = button('导入策略配置 JSON', () => {
    const dlg = el('dialog', 'modal');
    const head = el('div', 'modal-head');
    const closeBtn = el('button', 'modal-close', '×');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
    append(head, el('h2', '', '导入策略配置 JSON'), closeBtn);
    const form = el('form', 'modal-body stack');
    const jsonInp = field('粘贴通过「导出脱敏配置」生成的 JSON 内容', '', { multiline: true, rows: 10, mono: true, required: true, placeholder: '{"schema_version":"1.0","config":{...}}' });
    const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
    const goBtn = submitButton('校验并导入配置');
    append(form, notice('导入时自动跳过并保护管理员凭据、API Token、HTTPS 证书与 AI 密钥，仅应用站点、规则、语义与访问控制策略。'), jsonInp.wrap, append(el('div', 'form-actions'), cancelBtn, goBtn));
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      let parsed;
      try { parsed = JSON.parse(jsonInp.input.value); } catch (err) { formFeedback(form, new Error('JSON 语法无效：' + err.message)); return; }
      const body = parsed && parsed.config ? parsed : { config: parsed };
      await busy(goBtn, async () => {
        try {
          const res = await api('/api/v1/system/config-import', { method: 'POST', body });
          ctx.toast(res.note || '配置已导入并热生效');
          dlg.close(); dlg.remove();
          await ctx.reload();
        } catch (e) { formFeedback(form, e); }
      });
    });
    append(dlg, head, form);
    document.body.append(dlg);
    dlg.showModal();
    dlg.addEventListener('cancel', () => dlg.remove());
  }, 'sm');
  const resetBtn = button('恢复默认安全基线', async () => {
    if (!await confirmAction('恢复默认安全基线', '确认将全局模式、自定义规则、限频与语义模块重置为出厂默认安全基线？管理员账号、站点列表、HTTPS 证书与审计日志将被完整保留。')) return;
    try {
      const r = await api('/api/v1/system/reset-defaults', { method: 'POST', body: { confirm: true, reset_sites: false } });
      ctx.toast(r.note || '已恢复默认安全基线');
      await ctx.reload();
    } catch (e) { ctx.toast(e.message, 'error'); }
  }, 'sm danger');
  const tokBtn = button('生成 / 轮换 API Token', async () => {
    if (!await confirmAction('轮换 API Token', '确认生成新的 API Token？旧 Token 将立即失效。')) return;
    try {
      const r = await api('/api/v1/system/api-token/rotate', { method: 'POST', body: {} });
      showCopyModal('新 API Token 已生成', '请立即复制保存，关闭后将不再展示明文', r.api_token);
    } catch (e) { ctx.toast(e.message, 'error'); }
  }, 'sm danger');
  actBar.append(swLink, expBtn, impBtn, resetBtn, tokBtn);
  stack.append(panel('开放接口文档、配置导入导出与 API Token', '', append(el('div', 'panel-body'), actBar)));

  // 4) SecLang Compatibility Analyzer & Paranoia Level
  const slConf = await ctx.get('/api/v1/seclang/exceptions').catch(() => ({ paranoia_level: 1, exceptions: [] }));
  if (ctx.active()) {
    const slForm = el('form', 'stack');
    const plSel = field('CRS 严格等级 (Paranoia Level)', String(slConf.paranoia_level || 1), {
      choices: [['1', 'PL1 — 默认平衡（低误报）'], ['2', 'PL2 — 标准增强'], ['3', 'PL3 — 严格防护'], ['4', 'PL4 — 最高严格（高敏场景）']]
    });
    const savePL = submitButton('保存严格等级');
    append(slForm, append(el('div', 'form-grid'), plSel.wrap), append(el('div', 'form-actions'), savePL));
    slForm.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(savePL, async () => {
        try {
          await api('/api/v1/seclang/exceptions', {
            method: 'PUT',
            body: { paranoia_level: Number(plSel.input.value) || 1, exceptions: slConf.exceptions || [] }
          });
          ctx.toast('CRS 严格等级已保存');
          await ctx.reload();
        } catch (e) { formFeedback(slForm, e); }
      });
    });

    const anForm = el('form', 'stack');
    const confArea = field('粘贴 SecLang 规则内容 (.conf)', 'SecRuleEngine On\nSecRule ARGS "@detectSQLi" "id:942100,phase:2,deny,status:403"', { rows: 4, required: true });
    const anOut = el('div', 'stack');
    const anBtn = submitButton('执行 L1 / L2 / L3 兼容性迁移分析');
    append(anForm, confArea.wrap, append(el('div', 'form-actions'), anBtn), anOut);
    anForm.addEventListener('submit', async ev => {
      ev.preventDefault();
      await busy(anBtn, async () => {
        try {
          const r = await api('/api/v1/seclang/analyze', { method: 'POST', body: { content: confArea.input.value } });
          const fRows = (r.findings || []).map(x => [
            `L${x.line}`, el('code', '', x.directive),
            badge(x.level, x.level === 'L1' ? 'good' : (x.level === 'L2' ? 'info' : 'warn')),
            x.message, x.alternative || '—'
          ]);
          anOut.replaceChildren(
            statGrid([
              ['总指令数', number(r.total_directives), 'teal'],
              ['L1 完全兼容', number(r.l1_count), 'emerald'],
              ['L2 行为兼容', number(r.l2_count), 'sky'],
              ['L3 显式拒绝', number(r.l3_count), r.l3_count > 0 ? 'rose' : 'emerald'],
            ]),
            table(['行号', '指令', '级别', '说明', '替代建议'], fRows, '无指令')
          );
        } catch (e) { formFeedback(anForm, e); }
      });
    });
    stack.append(panel('SecLang 规则兼容配置与迁移分析', '自动校验 SecLang 规则兼容性，拦截危险遗留指令并给出替代方案', append(el('div', 'panel-body stack'), slForm, anForm)));
  }

  target.replaceChildren(stack);
}

/* ==================== 11) 用户组、细分权限与管理员账号安全 ==================== */
function openUserGroupModal(existing, allGroups, catalog, ctx) {
  const isEdit = !!existing;
  const dlg = el('dialog', 'modal');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', isEdit ? `编辑用户组 · ${existing.name}` : '新建自定义用户组'), closeBtn);

  const form = el('form', 'modal-body stack');
  const nameInp = field('用户组名称', existing?.name || '', { required: true, placeholder: '例如：华东业务运维组' });
  const descInp = field('权限说明（可选）', existing?.description || '', { placeholder: '说明该用户组的职责边界' });

  const selected = new Set(existing?.permissions || ['dashboard:read', 'sites:read']);
  const checks = [];
  const byGroup = new Map();
  catalog.forEach(p => {
    if (!byGroup.has(p.group)) byGroup.set(p.group, []);
    byGroup.get(p.group).push(p);
  });

  const permWrap = el('div', 'stack');
  const selAllBtn = button('全选', () => checks.forEach(([, inp]) => { inp.checked = true; }), 'sm');
  const clrAllBtn = button('清空', () => checks.forEach(([, inp]) => { inp.checked = false; }), 'sm');
  permWrap.append(append(el('div', 'row'), el('strong', '', '细分权限点勾选'), el('span', 'spacer'), selAllBtn, clrAllBtn));

  const permGrid = el('div', 'perm-grid');
  for (const [grpName, list] of byGroup.entries()) {
    const card = el('div', 'perm-group');
    card.append(el('div', 'perm-group-title', grpName));
    list.forEach(p => {
      const c = checkbox(`${p.label}`, selected.has(p.key), p.key);
      checks.push([p.key, c.input]);
      card.append(c.wrap);
    });
    permGrid.append(card);
  }
  permWrap.append(permGrid);

  const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
  const saveBtn = submitButton(isEdit ? '保存权限修改' : '创建用户组');
  append(form, append(el('div', 'form-grid'), nameInp.wrap, descInp.wrap), permWrap, append(el('div', 'form-actions'), cancelBtn, saveBtn));

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!form.reportValidity()) return;
    const perms = checks.filter(([, inp]) => inp.checked).map(([k]) => k);
    if (!perms.length) { formFeedback(form, new Error('请至少勾选一项细分权限')); return; }
    const item = {
      id: existing?.id || ('grp_' + Date.now().toString(36)),
      name: nameInp.input.value.trim(),
      description: descInp.input.value.trim(),
      permissions: perms,
      built_in: false,
    };
    const custom = allGroups.filter(g => !g.built_in);
    const next = isEdit ? custom.map(g => (g.id === item.id ? item : g)) : [...custom, item];
    await busy(saveBtn, async () => {
      try {
        await api('/api/v1/user-groups', { method: 'PUT', body: { groups: next } });
        ctx.toast(isEdit ? '用户组权限已更新' : '新用户组已创建');
        dlg.close(); dlg.remove();
        await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });

  append(dlg, head, form);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

function openConsoleUserModal(existing, groups, ctx) {
  const isEdit = !!existing;
  const dlg = el('dialog', 'modal');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', isEdit ? `编辑成员 · ${existing.username}` : '添加控制台成员'), closeBtn);

  const form = el('form', 'modal-body stack');
  const userInp = field('登录用户名', existing?.username || '', { required: true, placeholder: '2-64 位字母数字，如 ops_alice' });
  const nameInp = field('成员姓名 / 显示名', existing?.display_name || '', { placeholder: '例如：张三（安全运维）' });
  const groupSel = field('所属用户组', existing?.group_id || (groups[1]?.id || groups[0]?.id || ''), {
    choices: groups.map(g => [g.id, `${g.name}（${(g.permissions || []).length} 项权限）`])
  });
  const passInp = field(isEdit ? '重置登录密码（留空不修改）' : '登录密码（不少于 8 位）', '', {
    type: 'password', required: !isEdit, minLength: 8, placeholder: isEdit ? '留空保持原密码' : '至少 8 位字符'
  });
  const enChk = checkbox('启用该成员账号', existing ? existing.enabled !== false : true);
  const cancelBtn = button('取消', () => { dlg.close(); dlg.remove(); }, 'sm');
  const saveBtn = submitButton(isEdit ? '保存成员信息' : '创建成员账号');
  append(form, append(el('div', 'form-grid'), userInp.wrap, nameInp.wrap, groupSel.wrap, passInp.wrap), enChk.wrap, append(el('div', 'form-actions'), cancelBtn, saveBtn));

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!form.reportValidity()) return;
    await busy(saveBtn, async () => {
      try {
        await api('/api/v1/console-users', {
          method: isEdit ? 'PUT' : 'POST',
          body: {
            id: existing?.id || '',
            username: userInp.input.value.trim(),
            display_name: nameInp.input.value.trim(),
            group_id: groupSel.input.value,
            password: passInp.input.value,
            enabled: enChk.input.checked,
          }
        });
        ctx.toast(isEdit ? '成员信息已更新' : '新控制台成员已添加');
        dlg.close(); dlg.remove();
        await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });

  append(dlg, head, form);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

async function users(target, ctx) {
  const data = await ctx.get('/api/v1/user-groups');
  if (!ctx.active()) return;
  const groups = data.groups || [];
  const members = data.users || [];
  const catalog = data.permissions_catalog || [];
  const vault = data.vault || {};
  const vst = vault.status || {};
  const permLabel = Object.fromEntries(catalog.map(p => [p.key, p.label]));
  const stack = el('div', 'stack');

  // 0) Military-Grade Password Vault Posture Panel
  const keySourceLabel = {
    env_kms_memory_only: '环境变量 / KMS 纯内存零落盘（最高级）',
    systemd_load_credential_ram: 'systemd LoadCredential RAM 隔离注入（最高生产级）',
    isolated_keyfile_env: '独立隔离密钥文件（FBIWAF_MASTER_KEY_FILE）',
    isolated_keyfile_0600: '独立 0600 隔离密钥文件（与 config.json 分离）',
    ephemeral_memory: '进程内存临时密钥',
  }[vst.key_source] || vst.key_source || '独立 0600 隔离密钥';
  const vaultStrip = append(
    el('div', 'kpi-strip kpi-4'),
    append(el('div', 'kpi-cell'), el('span', 'kpi-label', '加密套件'), el('strong', 'kpi-num small-num good', 'Argon2id + AES-256-GCM'), el('span', 'kpi-meta', vst.pepper_algorithm || 'HMAC-SHA512 Pepper + AEAD')),
    append(el('div', 'kpi-cell'), el('span', 'kpi-label', '内存硬 KDF 强度'), el('strong', 'kpi-num small-num', `${Math.round((vst.memory_kib || 65536) / 1024)} MiB · t=${vst.time_cost || 3} · p=${vst.threads || 4}`), el('span', 'kpi-meta', 'RFC 9106 抗 GPU/ASIC 破解')),
    append(el('div', 'kpi-cell'), el('span', 'kpi-label', '密钥隔离与指纹'), el('strong', 'kpi-num small-num', `kid: ${vst.active_key_id || '—'}`), el('span', 'kpi-meta', keySourceLabel)),
    append(el('div', 'kpi-cell'), el('span', 'kpi-label', '军工级覆盖率'), el('strong', `kpi-num small-num ${vault.all_upgraded ? 'good' : 'warn'}`, `${number(vault.military_count || 0)} / ${number(vault.total_accounts || 0)} 账号`), el('span', 'kpi-meta', vault.all_upgraded ? '全部账号已受军工级信封保护' : `尚有 ${number(vault.legacy_count || 0)} 个旧版哈希待升级`))
  );
  const vaultBody = el('div', 'panel-body stack');
  vaultBody.append(
    vaultStrip,
    notice('纵深防泄密机制：密码先经独立隔离主密钥派生的 HMAC-SHA512 Pepper 混合，再经 64 MiB RFC 9106 Argon2id 内存硬派生，最终以 AES-256-GCM 认证信封加密落盘（AAD 防参数降级篡改），验证完毕立即清零内存缓冲。即便服务器存在任意文件读取漏洞导致 config.json 泄露，攻击者也无法离线破解或篡改密码。', 'success')
  );
  if (vault.root_cipher && vault.root_cipher !== 'military_argon2id_aead') {
    const upForm = el('form', 'sl-inline-action-row');
    const upPass = field('当前管理员密码（一键升级当前主账号至军工级加密）', '', { type: 'password', required: true, placeholder: '输入当前密码以立即重加密为 $fbi-mil$v1$' });
    const upBtn = submitButton('立即升级至军工级加密');
    append(upForm, upPass.wrap, upBtn);
    upForm.addEventListener('submit', async ev => {
      ev.preventDefault();
      if (!upForm.reportValidity()) return;
      await busy(upBtn, async () => {
        try {
          await api('/api/v1/auth/vault/upgrade', { method: 'POST', body: { current_password: upPass.input.value } });
          ctx.toast('主管理员密码已升级至军工级加密存储（Argon2id 64MiB + Pepper + AES-256-GCM）');
          await ctx.reload();
        } catch (e) { formFeedback(upForm, e); }
      });
    });
    vaultBody.append(notice('检测到主管理员当前仍使用旧版 bcrypt 哈希，建议立即点击下方按钮原密升级至军工级加密信封（无需更改密码）。', 'warning'), upForm);
  }
  stack.append(panel('军工级密码加密存储保险箱', '密钥分离（Key-Split）· 抗文件读取泄露 · 抗 GPU/ASIC 离线爆破 · 内存自动清零', vaultBody, badge(vault.all_upgraded ? '军工级全覆盖' : '可一键升级', vault.all_upgraded ? 'good' : 'warn', true)));

  // 1) Admin self-service username & password change
  const credForm = el('form', 'stack');
  const curPass = field('当前管理员密码（必填核验）', '', { type: 'password', required: true, placeholder: '输入当前登录密码' });
  const newUser = field('管理员用户名', data.admin_username || 'admin', { required: true, placeholder: '可修改为新的管理员用户名' });
  const newPass = field('新登录密码（留空则仅修改用户名）', '', { type: 'password', minLength: 8, maxLength: 1024, placeholder: '至少 8 位，支持最长 1024 字节长口令' });
  const confirmPass = field('确认新登录密码', '', { type: 'password', maxLength: 1024, placeholder: '再次输入新密码' });
  const saveCredBtn = submitButton('保存并更新管理员凭据');
  append(credForm,
    notice('修改管理员用户名或密码后立即以军工级加密信封（$fbi-mil$v1$）持久化保存，系统将自动退出当前会话，请使用新凭据重新登录。'),
    append(el('div', 'form-grid'), curPass.wrap, newUser.wrap, newPass.wrap, confirmPass.wrap),
    append(el('div', 'form-actions'), saveCredBtn)
  );
  credForm.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!credForm.reportValidity()) return;
    if (newPass.input.value && newPass.input.value !== confirmPass.input.value) {
      formFeedback(credForm, new Error('两次输入的新密码不一致'));
      return;
    }
    if (!await confirmAction('修改管理员账号凭据', '确认保存新的管理员用户名 / 密码？保存后需使用新凭据重新登录。')) return;
    await busy(saveCredBtn, async () => {
      try {
        await api('/api/v1/auth/credentials', {
          method: 'PUT',
          body: {
            current_password: curPass.input.value,
            new_username: newUser.input.value.trim(),
            new_password: newPass.input.value,
          }
        });
        ctx.expire('管理员用户名 / 密码已更新，请使用新凭据重新登录。');
      } catch (e) { formFeedback(credForm, e); }
    });
  });
  stack.append(panel('管理员账号安全（修改用户名与密码）', `当前登录管理员：${data.admin_username || 'admin'}`, append(el('div', 'panel-body'), credForm)));

  // 2) User Groups & Granular Permissions
  const addGrpBtn = button('+ 新建用户组', () => openUserGroupModal(null, groups, catalog, ctx), 'sm primary');
  const memberCountByGroup = {};
  members.forEach(m => { memberCountByGroup[m.group_id] = (memberCountByGroup[m.group_id] || 0) + 1; });
  const grpRows = groups.map(g => {
    const chips = el('div', 'cert-domains');
    (g.permissions || []).slice(0, 5).forEach(k => chips.append(el('span', 'cert-chip', permLabel[k] || k)));
    if ((g.permissions || []).length > 5) chips.append(el('span', 'cert-chip', `+${g.permissions.length - 5} 项`));
    const acts = g.built_in
      ? el('span', 'small', '内置标准组')
      : append(el('div', 'actions'),
          button('编辑权限', () => openUserGroupModal(g, groups, catalog, ctx), 'sm'),
          button('删除', async () => {
            if (!await confirmAction('删除用户组', `确认删除自定义用户组「${g.name}」？`)) return;
            const next = groups.filter(x => !x.built_in && x.id !== g.id);
            try { await api('/api/v1/user-groups', { method: 'PUT', body: { groups: next } }); ctx.toast('用户组已删除'); await ctx.reload(); }
            catch (e) { ctx.toast(e.message, 'error'); }
          }, 'sm danger')
        );
    return [
      append(el('div'), el('strong', '', g.name), g.description ? el('div', 'sub', g.description) : null),
      badge(g.built_in ? '内置' : '自定义', g.built_in ? 'info' : 'good'),
      chips,
      `${number(memberCountByGroup[g.id] || 0)} 人`,
      acts,
    ];
  });
  stack.append(panel('用户组与细分权限管理', `共 ${groups.length} 个用户组 · 支持 14 项细粒度权限组合`, table(['用户组', '类型', '已授权权限', '成员数', '操作'], grpRows, '暂无用户组'), addGrpBtn));

  // 3) Console Members
  const addUserBtn = button('+ 添加成员', () => openConsoleUserModal(null, groups, ctx), 'sm primary');
  const usrRows = members.map(u => {
    const acts = append(el('div', 'actions'),
      button('编辑', () => openConsoleUserModal(u, groups, ctx), 'sm'),
      button('删除', async () => {
        if (!await confirmAction('删除控制台成员', `确认删除成员「${u.username}」？`)) return;
        try { await api(`/api/v1/console-users?id=${encodeURIComponent(u.id)}`, { method: 'DELETE' }); ctx.toast('成员已删除'); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm danger')
    );
    const isMil = u.password_cipher === 'military_argon2id_aead';
    return [
      append(el('div'), el('strong', '', u.username), u.display_name ? el('div', 'sub', u.display_name) : null),
      badge(u.group_name || u.group_id, 'info'),
      badge(isMil ? '军工级加密' : '旧版 bcrypt', isMil ? 'good' : 'warn'),
      badge(u.enabled ? '已启用' : '已停用', u.enabled ? 'good' : ''),
      u.updated_at ? date(u.updated_at) : '—',
      acts,
    ];
  });
  stack.append(panel('控制台成员管理', `共 ${members.length} 名子账号成员`, table(['用户名 / 姓名', '所属用户组', '加密等级', '状态', '更新时间', '操作'], usrRows, '尚未添加子账号成员，点击右上角「+ 添加成员」分配用户组权限'), addUserBtn));

  target.replaceChildren(stack);
}


/* ==================== 12) AI 防御维护中心（OpenAI 兼容接入 + 9 大能力 + 人工审批门禁） ==================== */
function openAITaskDetailModal(rec, ctx) {
  const dlg = el('dialog', 'modal');
  const head = el('div', 'modal-head');
  const closeBtn = el('button', 'modal-close', '×');
  closeBtn.type = 'button';
  closeBtn.addEventListener('click', () => { dlg.close(); dlg.remove(); });
  append(head, el('h2', '', `${rec.task_name} · 详情报告`), closeBtn);

  const body = el('div', 'modal-body stack');
  body.append(definition([
    ['任务 ID', rec.id],
    ['状态', rec.status],
    ['风险等级', rec.risk_level],
    ['固定模型 model_id', rec.model_id],
    ['提示词版本', rec.prompt_version],
    ['输出 Schema', rec.output_schema],
    ['推理耗时', `${rec.latency_ms || 0} ms`],
    ['创建时间', date(rec.created_at)],
  ]));
  if (rec.input_summary) {
    body.append(append(el('div', 'stack'), el('strong', '', '脱敏输入摘要'), el('pre', 'code-block', rec.input_summary)));
  }
  if (rec.output) {
    body.append(append(el('div', 'stack'), el('strong', '', 'AI 防御分析与建议输出（只读草案，未自动生效）'), el('pre', 'code-block', rec.output)));
  }
  if (rec.error) {
    body.append(notice(`执行错误：${rec.error}`, 'error'));
  }
  if (rec.review_note) {
    body.append(notice(`审批备注：${rec.review_note}`));
  }

  const acts = el('div', 'form-actions');
  if (rec.status === 'WAITING_APPROVAL') {
    const appBtn = button('人工批准归档', async () => {
      await busy(appBtn, async () => {
        try {
          await api(`/api/v1/ai/tasks/${encodeURIComponent(rec.id)}/approve`, { method: 'POST', body: { note: '控制台人工审阅通过' } });
          ctx.toast('任务已人工批准');
          dlg.close(); dlg.remove();
          await ctx.reload();
        } catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'primary sm');
    const rejBtn = button('拒绝草案', async () => {
      await busy(rejBtn, async () => {
        try {
          await api(`/api/v1/ai/tasks/${encodeURIComponent(rec.id)}/reject`, { method: 'POST', body: { note: '控制台人工驳回' } });
          ctx.toast('任务已拒绝');
          dlg.close(); dlg.remove();
          await ctx.reload();
        } catch (e) { ctx.toast(e.message, 'error'); }
      });
    }, 'danger sm');
    acts.append(rejBtn, appBtn);
  }
  acts.append(button('关闭', () => { dlg.close(); dlg.remove(); }, 'sm'));
  body.append(acts);
  append(dlg, head, body);
  document.body.append(dlg);
  dlg.showModal();
  dlg.addEventListener('cancel', () => dlg.remove());
}

async function ai_ops(target, ctx) {
  const [provRes, tasksRes] = await Promise.allSettled([
    ctx.get('/api/v1/ai/provider'),
    ctx.get('/api/v1/ai/tasks'),
  ]);
  if (!ctx.active()) return;
  const pData = provRes.status === 'fulfilled' ? provRes.value : {};
  const prov = pData.provider || {};
  const catalog = pData.task_catalog || [];
  const tasks = tasksRes.status === 'fulfilled' ? (tasksRes.value.items || []) : [];
  const stack = el('div', 'stack');

  // 1) Status overview strip
  stack.append(panel('AI 推理模型接入状态与安全护栏', '密钥隔离于 0600 独立密钥文件，不入配置库、不进日志、不自动改动线上防护策略', append(el('div', 'panel-body'), statGrid([
    ['接入状态', prov.enabled ? '已启用' : '未启用', prov.enabled ? 'emerald' : 'amber', prov.enabled ? '人工审批门禁生效' : '保存配置后可开启'],
    ['API Key 状态', prov.key_configured ? '已配置（隔离存储）' : '未配置', prov.key_configured ? 'emerald' : 'rose', prov.key_fingerprint || '无密钥指纹'],
    ['当前固定模型', prov.default_model || '未选择', prov.default_model ? 'teal' : 'amber', '不静默切换模型'],
    ['累计维护任务', number(tasks.length), 'sky', `待审批 ${tasks.filter(t => t.status === 'WAITING_APPROVAL').length} 项`],
  ]))));

  // 2) Provider configuration + Model Discovery + Minimal Inference Test
  const form = el('form', 'stack');
  const enChk = checkbox('启用 AI 推理模型防御维护助手', !!prov.enabled);
  const privChk = checkbox('允许内网 / 本机推理端点（如 Ollama / vLLM，仍强制屏蔽 169.254.169.254 元数据地址）', !!prov.allow_private_endpoint);
  const urlInp = field('OpenAI 兼容 Base URL', prov.base_url || 'https://api.openai.com/v1', { required: true, placeholder: 'https://api.openai.com/v1' });
  const keyInp = field(
    prov.key_configured ? `API Key（已配置，指纹 ${prov.key_fingerprint}；留空保持不变，填写即轮换）` : 'API Key（仅写入隔离密钥文件，绝不回显明文）',
    '',
    { type: 'password', placeholder: prov.key_configured ? '留空保持原 Key，输入新值则轮换' : 'sk-...' }
  );
  const orgInp = field('Organization（可选）', prov.organization || '', { placeholder: 'org-...' });
  const projInp = field('Project（可选）', prov.project || '', { placeholder: 'proj_...' });

  const modelChoices = prov.default_model
    ? [[prov.default_model, `${prov.default_model}（当前已固定）`]]
    : [['', '请先保存 Key 后点击「获取可用模型」']];
  const modelSel = field('默认固定推理模型 (model_id)', prov.default_model || '', { choices: modelChoices });
  const promptVerInp = field('提示词版本 (Prompt Version)', prov.prompt_version || 'v1.0-strict-defensive', { required: true });
  const schemaInp = field('输出 Schema 标识', prov.output_schema || 'fbiwaf.ai.advisory.v1', { required: true });
  const timeoutInp = field('单次推理超时（秒，5–180）', String(prov.timeout_sec || 30), { type: 'number', min: 5, max: 180 });
  const tokInp = field('最大输出 Token（64–16384）', String(prov.max_tokens || 1024), { type: 'number', min: 64, max: 16384 });
  const concInp = field('最大并发任务数（1–10）', String(prov.max_concurrency || 2), { type: 'number', min: 1, max: 10 });
  const dailyLimInp = field('每日最大任务数（1–5000）', String(prov.daily_task_limit || 100), { type: 'number', min: 1, max: 5000 });
  const budgetInp = field('日费用预算上限 (USD)', String(prov.daily_budget_usd ?? 5), { type: 'number', min: 0, step: '0.5' });

  const probeFeedback = el('div');

  const fetchModelsBtn = button('获取当前 Key 可用模型', async () => {
    await busy(fetchModelsBtn, async () => {
      try {
        const res = await api('/api/v1/ai/models');
        const list = res.models || [];
        if (!list.length) {
          probeFeedback.replaceChildren(notice('接口返回成功，但当前 Key 下未发现可用模型。', 'warning'));
          return;
        }
        const prev = modelSel.input.value;
        modelSel.input.replaceChildren();
        list.forEach(m => {
          const o = el('option', '', m.owned_by ? `${m.id} (${m.owned_by})` : m.id);
          o.value = m.id;
          if (m.id === prev) o.selected = true;
          modelSel.input.append(o);
        });
        probeFeedback.replaceChildren(notice(`成功拉取 ${list.length} 个当前 Key 有权限的模型，请在「默认固定推理模型」下拉框中选择并点击「保存接入配置」。`));
      } catch (e) {
        probeFeedback.replaceChildren(notice(e.message, 'error'));
      }
    });
  }, 'sm');

  const testBtn = button('最小推理请求验证', async () => {
    await busy(testBtn, async () => {
      try {
        const chosen = modelSel.input.value || prov.default_model;
        const res = await api('/api/v1/ai/provider/test', { method: 'POST', body: { model_id: chosen } });
        probeFeedback.replaceChildren(notice(`最小推理验证通过！模型：${res.model_id} · 耗时：${res.latency_ms} ms · 返回：${res.reply}`));
      } catch (e) {
        probeFeedback.replaceChildren(notice(e.message, 'error'));
      }
    });
  }, 'sm');

  const revokeBtn = button('撤销 API Key 并禁用', async () => {
    if (!await confirmAction('撤销 AI API Key', '确认立即销毁本地隔离密钥文件并禁用 AI 接入？')) return;
    await busy(revokeBtn, async () => {
      try {
        await api('/api/v1/ai/provider', { method: 'DELETE' });
        ctx.toast('API Key 已撤销并禁用 AI 接入');
        await ctx.reload();
      } catch (e) { ctx.toast(e.message, 'error'); }
    });
  }, 'sm danger');

  const saveProvBtn = submitButton('保存接入配置');
  append(form,
    append(el('div', 'row'), enChk.wrap, privChk.wrap),
    append(el('div', 'form-grid'), urlInp.wrap, keyInp.wrap, orgInp.wrap, projInp.wrap, modelSel.wrap, promptVerInp.wrap, schemaInp.wrap, timeoutInp.wrap, tokInp.wrap, concInp.wrap, dailyLimInp.wrap, budgetInp.wrap),
    probeFeedback,
    append(el('div', 'form-actions'), fetchModelsBtn, testBtn, prov.key_configured ? revokeBtn : null, saveProvBtn)
  );

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    if (!form.reportValidity()) return;
    await busy(saveProvBtn, async () => {
      try {
        const body = {
          enabled: enChk.input.checked,
          base_url: urlInp.input.value.trim(),
          organization: orgInp.input.value.trim(),
          project: projInp.input.value.trim(),
          allow_private_endpoint: privChk.input.checked,
          default_model: modelSel.input.value.trim(),
          prompt_version: promptVerInp.input.value.trim(),
          output_schema: schemaInp.input.value.trim(),
          timeout_sec: Number(timeoutInp.input.value) || 30,
          max_tokens: Number(tokInp.input.value) || 1024,
          max_concurrency: Number(concInp.input.value) || 2,
          daily_task_limit: Number(dailyLimInp.input.value) || 100,
          daily_budget_usd: Number(budgetInp.input.value) || 0,
        };
        if (keyInp.input.value.trim()) body.api_key = keyInp.input.value.trim();
        await api('/api/v1/ai/provider', { method: 'PUT', body });
        ctx.toast('AI 推理模型配置已保存（密钥已隔离存储）');
        await ctx.reload();
      } catch (e) { formFeedback(form, e); }
    });
  });

  stack.append(panel('OpenAI 兼容推理模型接入配置', '支持 OpenAI 官方、DeepSeek、Qwen、Azure 或自建 vLLM/Ollama 兼容接口', append(el('div', 'panel-body'), form)));

  // 2.5) Ironclad AI Guardrails & Custom Prompt Editor + One-Click Reset
  const guardrails = pData.guardrails || {};
  const customizedCount = catalog.filter(c => c.is_customized).length;
  const hardRulesList = el('ul', 'stack');
  (guardrails.hard_rules || [
    '零工具调用权限：推理请求硬禁用 tools/functions，AI 无法操作配置、文件或命令',
    '只读草案边界：auto_apply 永久锁定 false，require_approval 永久锁定 true',
    '内核安全宪章置顶且不可覆盖：用户提示词仅作从属任务指令，无法越狱覆写',
    '双道越权防火墙：保存与执行前强拦截越狱、关防护、跳审批、执行命令与窃密指令',
    '出站输出净化与审计：响应自动脱敏并检测高危片段，所有提示词变更全量留痕',
  ]).forEach(ruleText => hardRulesList.append(el('li', 'small', ruleText)));

  const charterDetails = el('details', 'json-details');
  append(charterDetails, el('summary', '', '查看不可覆盖的内核安全宪章原文（硬锁定在每次推理 system 顶部）'), el('pre', '', guardrails.charter_text || ''));

  const lockBadges = append(
    el('div', 'row'),
    badge('零工具权限 · 硬锁定', 'good', true),
    badge('auto_apply=false · 硬锁定', 'good', true),
    badge('强制人工审批 · 硬锁定', 'good', true),
    badge('内核宪章不可覆盖', 'info', true),
    badge(`自定义提示词 ${customizedCount} / ${catalog.length}`, customizedCount > 0 ? 'warn' : '')
  );

  let selectedPromptKey = catalog[0]?.key || 'alert_fp_analysis';
  const promptSel = field('选择要自定义提示词的维护任务', selectedPromptKey, {
    choices: catalog.map(t => [t.key, `${t.name}${t.is_customized ? ' [已自定义]' : ' [默认]'}`]),
    full: true,
  });
  const promptArea = field('任务提示词内容（严格从属于内核安全宪章，上限 2000 字符）', '', {
    multiline: true,
    rows: 6,
    full: true,
    maxLength: 2000,
    hint: '仅限防御分析、归因与只读草案要求；包含越狱、关闭防护、跳过审批、执行命令或导密等指令将被安全护栏直接拒绝。',
  });
  const promptMetaRow = el('div', 'row');
  const defaultPreview = el('details', 'json-details');
  const defaultPre = el('pre', '');
  append(defaultPreview, el('summary', '', '对比查看该任务的内置默认提示词原文'), defaultPre);
  const promptFeedback = el('div', 'sl-empty-collapse');

  const syncPromptEditor = () => {
    const item = catalog.find(x => x.key === promptSel.input.value) || catalog[0];
    if (!item) return;
    selectedPromptKey = item.key;
    promptArea.input.value = item.effective_prompt || item.default_prompt || '';
    defaultPre.textContent = item.default_prompt || '';
    const countEl = el('span', 'small mono', `当前字数：${promptArea.input.value.length} / 2000`);
    promptMetaRow.replaceChildren(
      badge(item.is_customized ? '当前生效：用户自定义提示词' : '当前生效：系统默认提示词', item.is_customized ? 'warn' : 'good', true),
      countEl
    );
    promptArea.input.oninput = () => { countEl.textContent = `当前字数：${promptArea.input.value.length} / 2000`; };
    promptFeedback.replaceChildren();
  };
  promptSel.input.addEventListener('change', syncPromptEditor);
  syncPromptEditor();

  const savePromptBtn = button('保存自定义提示词', null, 'primary sm');
  savePromptBtn.type = 'submit';
  const resetOneBtn = button('一键恢复当前任务默认提示词', async ev => {
    const btn = ev.currentTarget;
    if (!await confirmAction('恢复当前任务默认提示词', `确认将「${(catalog.find(x => x.key === selectedPromptKey)?.name) || selectedPromptKey}」恢复为系统默认提示词？`)) return;
    await busy(btn, async () => {
      try {
        await api('/api/v1/ai/prompts/reset', { method: 'POST', body: { task_type: selectedPromptKey } });
        ctx.toast('已一键恢复该任务的默认提示词');
        await ctx.reload();
      } catch (e) { promptFeedback.replaceChildren(notice(e.message, 'error')); }
    });
  }, 'sm');
  const resetAllBtn = button('一键恢复全部默认提示词', async ev => {
    const btn = ev.currentTarget;
    if (!await confirmAction('恢复全部默认提示词', '确认清空所有任务的自定义提示词并一键恢复为系统默认版本？')) return;
    await busy(btn, async () => {
      try {
        await api('/api/v1/ai/prompts/reset', { method: 'POST', body: { all: true } });
        ctx.toast('已一键恢复全部 9 项任务的默认提示词');
        await ctx.reload();
      } catch (e) { promptFeedback.replaceChildren(notice(e.message, 'error')); }
    });
  }, 'sm danger');

  const promptForm = el('form', 'stack');
  append(
    promptForm,
    lockBadges,
    hardRulesList,
    charterDetails,
    el('hr', 'sl-divider'),
    promptSel.wrap,
    promptMetaRow,
    promptArea.wrap,
    defaultPreview,
    promptFeedback,
    append(el('div', 'actions'), savePromptBtn, resetOneBtn, resetAllBtn, button('前往全防御自迭代中心', () => ctx.navigate('autoevolve'), 'sm'))
  );
  promptForm.addEventListener('submit', async ev => {
    ev.preventDefault();
    await busy(savePromptBtn, async () => {
      promptFeedback.replaceChildren();
      try {
        await api('/api/v1/ai/prompts', { method: 'PUT', body: { task_type: selectedPromptKey, prompt: promptArea.input.value.trim() } });
        ctx.toast('自定义提示词已通过安全护栏校验并保存');
        await ctx.reload();
      } catch (e) {
        promptFeedback.replaceChildren(notice(e.message, 'error'));
      }
    });
  });

  stack.append(panel('AI 提示词自定义、一键恢复默认与防逾越硬护栏', '支持按任务定制防御分析提示词并随时一键还原；所有越权/越狱/关防护指令在服务端强拦截', append(el('div', 'panel-body'), promptForm)));

  // 3) 9 Defensive AI Maintenance Tasks Launcher
  const runForm = el('form', 'stack');
  const taskSel = field('选择 AI 维护任务（9 大防御维护能力）', catalog[0]?.key || 'alert_fp_analysis', {
    choices: catalog.map(t => [t.key, `${t.name} [${t.risk_level}] — ${t.summary}`]),
    full: true,
  });
  const ctxInp = field('补充上下文或排查重点（发送前自动脱敏，禁止粘贴明文密钥）', '', {
    multiline: true, rows: 3, full: true,
    placeholder: '例如：近期 /api/login 出现高频 403 拦截，请分析是否存在误报并给出观察期与临时例外建议。'
  });
  const runBtn = submitButton('执行 AI 防御分析任务');
  append(runForm, append(el('div', 'form-grid'), taskSel.wrap, ctxInp.wrap), append(el('div', 'form-actions'), runBtn));
  runForm.addEventListener('submit', async ev => {
    ev.preventDefault();
    await busy(runBtn, async () => {
      try {
        const rec = await api('/api/v1/ai/tasks', {
          method: 'POST',
          body: {
            task_type: taskSel.input.value,
            model_id: modelSel.input.value.trim() || prov.default_model || '',
            context: ctxInp.input.value.trim(),
          }
        });
        ctx.toast(`任务「${rec.task_name}」已完成，等待人工审批`);
        openAITaskDetailModal(rec, ctx);
        await ctx.reload();
      } catch (e) { formFeedback(runForm, e); }
    });
  });
  stack.append(panel('发起 9 大 AI 防御维护任务', '全部任务均在严格脱敏后调用已固定模型，输出仅作人工审阅草案，绝不静默改动生产策略', append(el('div', 'panel-body'), runForm)));

  // 4) Task History & Human Approval Queue
  const stBadge = st => {
    if (st === 'APPROVED') return badge('已批准', 'good');
    if (st === 'WAITING_APPROVAL') return badge('待审批', 'warn');
    if (st === 'REJECTED') return badge('已拒绝', '');
    return badge('失败', 'bad');
  };
  const taskRows = tasks.map(t => [
    append(el('div'), el('strong', '', t.task_name), el('div', 'sub mono', t.id)),
    badge(t.risk_level, t.risk_level === 'L3' ? 'warn' : 'info'),
    el('code', '', t.model_id || '—'),
    stBadge(t.status),
    `${t.latency_ms || 0} ms`,
    date(t.created_at),
    append(el('div', 'actions'),
      button('查看报告', () => openAITaskDetailModal(t, ctx), 'sm primary'),
      t.status === 'WAITING_APPROVAL' ? button('批准', async () => {
        try { await api(`/api/v1/ai/tasks/${encodeURIComponent(t.id)}/approve`, { method: 'POST', body: { note: '快速批准' } }); ctx.toast('已批准'); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm') : null,
      t.status === 'WAITING_APPROVAL' ? button('拒绝', async () => {
        try { await api(`/api/v1/ai/tasks/${encodeURIComponent(t.id)}/reject`, { method: 'POST', body: { note: '快速拒绝' } }); ctx.toast('已拒绝'); await ctx.reload(); }
        catch (e) { ctx.toast(e.message, 'error'); }
      }, 'sm danger') : null
    ),
  ]);
  stack.append(panel('AI 维护任务记录与人工审批队列', `共 ${tasks.length} 条记录`, table(['维护任务', '风险', '固定模型', '审批状态', '耗时', '时间', '操作'], taskRows, '尚未执行 AI 维护任务')));

  target.replaceChildren(stack);
}
