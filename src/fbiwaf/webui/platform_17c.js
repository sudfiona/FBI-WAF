/* ============================================================================
   FBI-WAF 控制台 · 17C 平台治理与安全增强页面（platform_17c.js）
   ----------------------------------------------------------------------------
   路由：
     1) #/ip-groups  — 17C.10 IP 组管理、黑白优先级切换与恶意 JA4 情报
     2) #/site-auth  — 17C.7 站点身份认证、统一 SSO 与访问申请审批
     3) #/ops        — 17A.6 维护模式、17C.14 Syslog 外发与 17C.15 数据保留策略
   无外部依赖与外链；复用 ui.js 组件与 app.css 设计令牌。
   ========================================================================== */
(function (w, d) {
  'use strict';

  var UI = w.UI || {};
  var E = UI.esc || function (s) { return String(s == null ? '' : s); };
  var P = w.PAGES || (w.PAGES = {});
  var NAV = w.NAV || [];
  var NAVMAP = w.NAVMAP || {};

  function registerNavItems() {
    var itemsToAdd = [
      { k: 'ip-groups', t: 'IP 组与 JA4 情报', icon: 'shield' },
      { k: 'site-auth', t: '站点身份认证', icon: 'lock' },
      { k: 'ops', t: '运维与外发', icon: 'gear' }
    ];
    var targetGroup = NAV.length > 0 ? NAV[NAV.length - 1].items : null;
    if (!targetGroup) return;
    for (var i = 0; i < itemsToAdd.length; i++) {
      var it = itemsToAdd[i];
      if (!NAVMAP[it.k]) {
        targetGroup.push(it);
        NAVMAP[it.k] = it;
      } else {
        delete NAVMAP[it.k].todo;
      }
    }
  }
  registerNavItems();

  function apiBase() { return w.FBIWAF_API_BASE || ''; }
  function getToken() {
    if (w.FBIWAF_API_TOKEN) return w.FBIWAF_API_TOKEN;
    try { return (w.localStorage && w.localStorage.getItem('fbiwaf.api_token')) || ''; } catch (e) { return ''; }
  }
  function apiV1(path, opts) {
    opts = opts || {};
    var headers = {};
    var tok = getToken();
    if (tok) headers['Authorization'] = 'Bearer ' + tok;
    var init = { method: opts.method || 'GET', credentials: 'same-origin', headers: headers };
    if (opts.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
      init.method = opts.method || 'POST';
    }
    return w.fetch(apiBase() + path, init).then(function (res) {
      return (res.text ? res.text() : Promise.resolve('')).then(function (raw) {
        var parsed = null;
        if (raw) { try { parsed = JSON.parse(raw); } catch (e) { parsed = null; } }
        if (!res.ok || (parsed && typeof parsed.code === 'number' && parsed.code !== 0 && parsed.code !== 200)) {
          throw new Error((parsed && (parsed.msg || parsed.error)) || ('HTTP ' + res.status));
        }
        return parsed && parsed.data !== undefined ? parsed.data : parsed;
      });
    });
  }
  function toast(msg, kind) { if (UI.toast) UI.toast(msg, kind || 'ok'); }

  /* ==================== 1) #/ip-groups ==================== */
  P['ip-groups'] = {
    title: 'IP 组与恶意 JA4 情报',
    sub: '17C.10 内置/自定义 IP 组、黑白名单优先级与社区恶意 JA4 指纹情报',
    mount: function (el, ctx) {
      var st = ctx.state || { groups: [], policy: { priority: 'whitelist_first', malicious_ja4_mode: 'observe' }, stats: {} };
      ctx.state = st;

      function load() {
        return Promise.all([
          apiV1('/api/v1/ip-groups').then(function (d) { st.groups = (d && d.groups) || []; st.stats = (d && d.stats) || {}; }).catch(function () {}),
          apiV1('/api/v1/acl-policy').then(function (d) { st.policy = (d && d.policy) || st.policy; }).catch(function () {})
        ]).then(render);
      }

      function render() {
        var rows = (st.groups || []).map(function (g) {
          return '<tr><td><code>' + E(g.id) + '</code></td><td>' + E(g.name) + '</td><td>' + E(g.kind) + '</td>' +
            '<td>' + E((g.entries || []).length) + ' 条</td><td>' + (g.read_only ? '只读内置' : '自定义') + '</td></tr>';
        }).join('');

        el.innerHTML =
          '<div class="card" style="padding:14px;margin-bottom:14px;">' +
            '<h3 style="margin-top:0;">黑白名单优先级与恶意 JA4 指纹策略</h3>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px;">' +
              '<label>黑白名单优先级<select id="acl-prio">' +
                '<option value="whitelist_first"' + (st.policy.priority !== 'blacklist_first' ? ' selected' : '') + '>白名单优先（默认）</option>' +
                '<option value="blacklist_first"' + (st.policy.priority === 'blacklist_first' ? ' selected' : '') + '>黑名单优先</option>' +
              '</select></label>' +
              '<label>恶意 JA4 情报动作<select id="acl-ja4">' +
                '<option value="observe"' + (st.policy.malicious_ja4_mode === 'observe' ? ' selected' : '') + '>仅观察（默认）</option>' +
                '<option value="block"' + (st.policy.malicious_ja4_mode === 'block' ? ' selected' : '') + '>拦截阻断</option>' +
                '<option value="off"' + (st.policy.malicious_ja4_mode === 'off' ? ' selected' : '') + '>关闭</option>' +
              '</select></label>' +
              '<label>绑定白名单 IP 组 ID（逗号分隔）<input id="acl-wids" value="' + E((st.policy.whitelist_group_ids || []).join(',')) + '" /></label>' +
              '<label>绑定黑名单 IP 组 ID（逗号分隔）<input id="acl-bids" value="' + E((st.policy.blacklist_group_ids || []).join(',')) + '" /></label>' +
            '</div>' +
            '<div style="margin-top:10px;"><button type="button" class="btn btn-primary btn-sm" id="acl-save">保存 ACL 与 JA4 策略</button></div>' +
          '</div>' +
          '<div class="card" style="padding:14px;">' +
            '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">' +
              '<strong>IP 组列表（共 ' + st.groups.length + ' 组）</strong>' +
              '<button type="button" class="btn btn-sm" id="ipg-add">+ 新建自定义 IP 组</button>' +
            '</div>' +
            '<table class="tbl"><thead><tr><th>ID</th><th>名称</th><th>类型</th><th>条目数</th><th>属性</th></tr></thead>' +
            '<tbody>' + (rows || '<tr><td colspan="5">暂无 IP 组</td></tr>') + '</tbody></table>' +
          '</div>';

        el.querySelector('#acl-save').onclick = function () {
          var splitCSV = function (v) { return v ? v.split(',').map(function (x) { return x.trim(); }).filter(Boolean) : []; };
          apiV1('/api/v1/acl-policy', {
            method: 'PUT',
            body: {
              priority: el.querySelector('#acl-prio').value,
              malicious_ja4_mode: el.querySelector('#acl-ja4').value,
              whitelist_group_ids: splitCSV(el.querySelector('#acl-wids').value),
              blacklist_group_ids: splitCSV(el.querySelector('#acl-bids').value)
            }
          }).then(function () { toast('ACL 与 JA4 策略已更新', 'ok'); load(); })
            .catch(function (err) { toast('保存失败: ' + err.message, 'err'); });
        };

        el.querySelector('#ipg-add').onclick = function () {
          var id = w.prompt('新 IP 组 ID（字母/数字/下划线）：', 'custom_grp_1');
          if (!id) return;
          var name = w.prompt('新 IP 组名称：', '自定义 IP 组');
          if (!name) return;
          var rawEntries = w.prompt('IP / CIDR / 范围（逗号分隔）：', '198.51.100.0/24');
          if (!rawEntries) return;
          var custom = st.groups.filter(function (g) { return !g.read_only && g.kind !== 'builtin'; });
          custom.push({ id: id.trim(), name: name.trim(), kind: 'custom', entries: rawEntries.split(',').map(function (x) { return x.trim(); }).filter(Boolean) });
          apiV1('/api/v1/ip-groups', { method: 'PUT', body: { groups: custom } })
            .then(function () { toast('IP 组已保存', 'ok'); load(); })
            .catch(function (err) { toast('保存失败: ' + err.message, 'err'); });
        };
      }
      load();
    }
  };

  /* ==================== 2) #/site-auth ==================== */
  P['site-auth'] = {
    title: '站点身份认证与统一 SSO',
    sub: '17C.7 站点访问口令保护、防爆破锁定、统一认证 SSO 与用户申请审批',
    mount: function (el, ctx) {
      var st = ctx.state || { sites: [], siteID: '', cfg: {}, approvals: [] };
      ctx.state = st;

      function load() {
        return apiV1('/api/v1/sites').then(function (data) {
          st.sites = Array.isArray(data) ? data : (data && data.sites) || [];
          if (!st.siteID && st.sites.length > 0) st.siteID = st.sites[0].id;
          var tasks = [apiV1('/api/v1/site-auth/approvals').then(function (d) { st.approvals = (d && d.items) || []; }).catch(function () {})];
          if (st.siteID) {
            tasks.push(apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/auth').then(function (d) { st.cfg = (d && d.config) || {}; }).catch(function () {}));
          }
          return Promise.all(tasks);
        }).then(render);
      }

      function render() {
        var siteOpts = (st.sites || []).map(function (s) {
          return '<option value="' + E(s.id) + '"' + (s.id === st.siteID ? ' selected' : '') + '>' + E(s.name || s.id) + '</option>';
        }).join('');
        var apRows = (st.approvals || []).map(function (a) {
          return '<tr><td><code>' + E(a.id) + '</code></td><td>' + E(a.site_id) + '</td><td>' + E(a.username) + '</td><td>' + E(a.reason) + '</td><td>' + E(a.status) + '</td>' +
            '<td>' + (a.status === 'pending' ? '<button class="btn btn-sm" data-dec="approve" data-id="' + E(a.id) + '">通过</button> <button class="btn btn-sm" data-dec="reject" data-id="' + E(a.id) + '">拒绝</button>' : '-') + '</td></tr>';
        }).join('');

        el.innerHTML =
          '<div class="card" style="padding:14px;margin-bottom:14px;">' +
            '<div style="display:flex;gap:10px;align-items:center;margin-bottom:10px;">' +
              '<label>站点：<select id="sa-site">' + (siteOpts || '<option value="">暂无站点</option>') + '</select></label>' +
            '</div>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;">' +
              '<label><input type="checkbox" id="sa-en"' + (st.cfg.enabled ? ' checked' : '') + ' /> 启用站点认证</label>' +
              '<label><input type="checkbox" id="sa-sso"' + (st.cfg.use_unified_sso ? ' checked' : '') + ' /> 加入统一认证 SSO</label>' +
              '<label><input type="checkbox" id="sa-req"' + (st.cfg.allow_access_request ? ' checked' : '') + ' /> 允许自助申请授权</label>' +
              '<label>触发模式<select id="sa-mode">' +
                '<option value="all"' + (st.cfg.mode === 'all' ? ' selected' : '') + '>全站启用</option>' +
                '<option value="conditional"' + (st.cfg.mode === 'conditional' ? ' selected' : '') + '>仅指定路径前缀</option>' +
                '<option value="skip_conditional"' + (st.cfg.mode === 'skip_conditional' ? ' selected' : '') + '>指定前缀加白跳过</option>' +
              '</select></label>' +
              '<label>路径前缀（逗号分隔）<input id="sa-paths" value="' + E((st.cfg.path_prefixes || []).join(',')) + '" /></label>' +
              '<label>登录页标题<input id="sa-title" value="' + E(st.cfg.login_title || '站点身份认证') + '" /></label>' +
            '</div>' +
            '<div style="margin-top:10px;"><button type="button" class="btn btn-primary btn-sm" id="sa-save">保存站点认证配置</button></div>' +
          '</div>' +
          '<div class="card" style="padding:14px;">' +
            '<h3 style="margin-top:0;">访问授权申请审批列表</h3>' +
            '<table class="tbl"><thead><tr><th>单号</th><th>站点</th><th>申请人</th><th>理由</th><th>状态</th><th>操作</th></tr></thead>' +
            '<tbody>' + (apRows || '<tr><td colspan="6">暂无审批申请</td></tr>') + '</tbody></table>' +
          '</div>';

        var sel = el.querySelector('#sa-site');
        if (sel) sel.onchange = function () { st.siteID = sel.value; load(); };
        el.querySelector('#sa-save').onclick = function () {
          if (!st.siteID) return;
          var rawP = el.querySelector('#sa-paths').value.trim();
          apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/auth', {
            method: 'PUT',
            body: {
              enabled: el.querySelector('#sa-en').checked,
              use_unified_sso: el.querySelector('#sa-sso').checked,
              allow_access_request: el.querySelector('#sa-req').checked,
              mode: el.querySelector('#sa-mode').value,
              path_prefixes: rawP ? rawP.split(',').map(function (x) { return x.trim(); }).filter(Boolean) : [],
              login_title: el.querySelector('#sa-title').value.trim(),
              users: st.cfg.users || [],
              providers: st.cfg.providers || []
            }
          }).then(function () { toast('站点认证配置已保存', 'ok'); load(); })
            .catch(function (err) { toast('保存失败: ' + err.message, 'err'); });
        };
        el.onclick = function (ev) {
          var b = ev.target.closest ? ev.target.closest('[data-dec]') : null;
          if (!b) return;
          apiV1('/api/v1/site-auth/approvals/decide', {
            method: 'POST',
            body: { id: b.getAttribute('data-id'), approve: b.getAttribute('data-dec') === 'approve', note: '控制台审批' }
          }).then(function () { toast('审批状态已更新', 'ok'); load(); })
            .catch(function (err) { toast('审批失败: ' + err.message, 'err'); });
        };
      }
      load();
    }
  };

  /* ==================== 3) #/ops ==================== */
  P['ops'] = {
    title: '运维治理与日志外发',
    sub: '17C.14 Syslog 外发（不含 Body）、17C.15 数据保留合规基线与 17A.6 TTL 维护模式',
    mount: function (el, ctx) {
      var st = ctx.state || { syslog: {}, retention: {}, cert: {}, sites: [], siteID: '', maint: {} };
      ctx.state = st;

      function load() {
        return Promise.all([
          apiV1('/api/v1/system/syslog').then(function (d) { st.syslog = (d && d.config) || {}; }).catch(function () {}),
          apiV1('/api/v1/system/retention').then(function (d) { st.retention = (d && d.retention) || {}; }).catch(function () {}),
          apiV1('/api/v1/system/console-cert').then(function (d) { st.cert = d || {}; }).catch(function () {}),
          apiV1('/api/v1/sites').then(function (data) {
            st.sites = Array.isArray(data) ? data : (data && data.sites) || [];
            if (!st.siteID && st.sites.length > 0) st.siteID = st.sites[0].id;
            if (st.siteID) {
              return apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/maintenance')
                .then(function (d) { st.maint = (d && d.maintenance) || {}; }).catch(function () {});
            }
          }).catch(function () {})
        ]).then(render);
      }

      function render() {
        var siteOpts = (st.sites || []).map(function (s) {
          return '<option value="' + E(s.id) + '"' + (s.id === st.siteID ? ' selected' : '') + '>' + E(s.name || s.id) + '</option>';
        }).join('');

        el.innerHTML =
          '<div class="card" style="padding:14px;margin-bottom:14px;">' +
            '<h3 style="margin-top:0;">控制台 HTTPS 证书管理（支持热更换，2 秒生效）</h3>' +
            '<div style="font-size:13px;margin-bottom:10px;line-height:1.7;">' +
              '<div><strong>当前状态：</strong>' + (st.cert.configured ? (st.cert.is_self_signed ? '自签 HTTPS 证书' : '自定义 HTTPS 证书') : '未配置') +
              ' · <strong>有效期至：</strong>' + E(st.cert.not_after || '-') + (st.cert.days_left ? ('（剩余 ' + E(st.cert.days_left) + ' 天）') : '') + '</div>' +
              '<div><strong>主题：</strong>' + E(st.cert.subject || '-') + ' · <strong>SAN：</strong>' + E((st.cert.sans || []).join(', ') || '-') + '</div>' +
            '</div>' +
            '<div style="display:grid;grid-template-columns:1fr 1fr;gap:10px;">' +
              '<label>新证书 PEM (fullchain.pem)<textarea id="cc-cert" rows="4" style="width:100%;" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>' +
              '<label>新私钥 PEM (privkey.key)<textarea id="cc-key" rows="4" style="width:100%;" placeholder="-----BEGIN PRIVATE KEY-----"></textarea></label>' +
            '</div>' +
            '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;">' +
              '<button type="button" class="btn btn-primary btn-sm" id="cc-replace">校验并热更换证书</button>' +
              '<button type="button" class="btn btn-sm" id="cc-selfsign">重新生成自签证书</button>' +
            '</div>' +
          '</div>' +
          '<div class="card" style="padding:14px;margin-bottom:14px;">' +
            '<h3 style="margin-top:0;">Syslog 外发设置（RFC5424，强制不含 Body 字段）</h3>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;">' +
              '<label><input type="checkbox" id="sys-en"' + (st.syslog.enabled ? ' checked' : '') + ' /> 启用 Syslog 外发</label>' +
              '<label>协议<select id="sys-net"><option value="udp"' + (st.syslog.network !== 'tcp' ? ' selected' : '') + '>UDP</option><option value="tcp"' + (st.syslog.network === 'tcp' ? ' selected' : '') + '>TCP</option></select></label>' +
              '<label>目标地址 (host:port)<input id="sys-addr" value="' + E(st.syslog.address || '') + '" placeholder="127.0.0.1:514" /></label>' +
              '<label>格式<select id="sys-fmt"><option value="cef"' + (st.syslog.format !== 'json' ? ' selected' : '') + '>CEF</option><option value="json"' + (st.syslog.format === 'json' ? ' selected' : '') + '>JSON</option></select></label>' +
            '</div>' +
            '<div style="margin-top:10px;"><button type="button" class="btn btn-primary btn-sm" id="sys-save">保存 Syslog 配置</button></div>' +
          '</div>' +
          '<div class="card" style="padding:14px;margin-bottom:14px;">' +
            '<h3 style="margin-top:0;">数据保留策略（网安法 ≥180天 / 审计日志 ≥3年不可缩短）</h3>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;">' +
              '<label>访问日志保留(天)<input type="number" id="ret-acc" value="' + E(st.retention.access_log_days || 180) + '" /></label>' +
              '<label>证据原文保留(天)<input type="number" id="ret-ev" value="' + E(st.retention.evidence_raw_days || 90) + '" /></label>' +
              '<label>审计日志保留(天)<input type="number" id="ret-aud" value="' + E(st.retention.audit_log_days || 1095) + '" /></label>' +
              '<label>磁盘预警水位(%)<input type="number" id="ret-warn" value="' + E(st.retention.disk_warn_pct || 80) + '" /></label>' +
            '</div>' +
            '<div style="margin-top:10px;"><button type="button" class="btn btn-primary btn-sm" id="ret-save">保存保留策略</button></div>' +
          '</div>' +
          '<div class="card" style="padding:14px;">' +
            '<h3 style="margin-top:0;">站点维护模式（强制 TTL ≤ 24h，到期自动恢复）</h3>' +
            '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;">' +
              '<label>站点<select id="mnt-site">' + (siteOpts || '<option value="">暂无站点</option>') + '</select></label>' +
              '<label><input type="checkbox" id="mnt-en"' + (st.maint.enabled ? ' checked' : '') + ' /> 开启维护模式</label>' +
              '<label>模式<select id="mnt-mode"><option value="observe"' + (st.maint.mode !== 'bypass' ? ' selected' : '') + '>仅观察不阻断</option><option value="bypass"' + (st.maint.mode === 'bypass' ? ' selected' : '') + '>全量放行并告警</option></select></label>' +
              '<label>有效期(分钟, ≤1440)<input type="number" id="mnt-ttl" value="120" /></label>' +
              '<label>原因<input id="mnt-reason" value="' + E(st.maint.reason || '') + '" placeholder="计划内变更" /></label>' +
            '</div>' +
            '<div style="margin-top:10px;"><button type="button" class="btn btn-primary btn-sm" id="mnt-save">应用维护模式</button></div>' +
          '</div>';

        el.querySelector('#cc-replace').onclick = function () {
          apiV1('/api/v1/system/console-cert', {
            method: 'PUT',
            body: {
              cert_pem: el.querySelector('#cc-cert').value.trim(),
              key_pem: el.querySelector('#cc-key').value.trim()
            }
          }).then(function () { toast('控制台 HTTPS 证书已更换（2 秒内热加载生效）', 'ok'); load(); })
            .catch(function (err) { toast('更换失败: ' + err.message, 'err'); });
        };
        el.querySelector('#cc-selfsign').onclick = function () {
          var cn = w.prompt('输入自签证书主域名或服务器 IP：', (w.location && w.location.hostname) || 'localhost');
          if (!cn) return;
          apiV1('/api/v1/system/console-cert/selfsign', {
            method: 'POST',
            body: { common_name: cn.trim(), days: 3650 }
          }).then(function () { toast('已重新生成自签证书（2 秒内热加载生效）', 'ok'); load(); })
            .catch(function (err) { toast('生成失败: ' + err.message, 'err'); });
        };
        el.querySelector('#sys-save').onclick = function () {
          apiV1('/api/v1/system/syslog', {
            method: 'PUT',
            body: {
              enabled: el.querySelector('#sys-en').checked,
              network: el.querySelector('#sys-net').value,
              address: el.querySelector('#sys-addr').value.trim(),
              format: el.querySelector('#sys-fmt').value
            }
          }).then(function () { toast('Syslog 配置已保存', 'ok'); load(); })
            .catch(function (err) { toast('保存失败: ' + err.message, 'err'); });
        };
        el.querySelector('#ret-save').onclick = function () {
          apiV1('/api/v1/system/retention', {
            method: 'PUT',
            body: {
              retention: {
                access_log_days: parseInt(el.querySelector('#ret-acc').value, 10) || 180,
                evidence_raw_days: parseInt(el.querySelector('#ret-ev').value, 10) || 90,
                audit_log_days: parseInt(el.querySelector('#ret-aud').value, 10) || 1095,
                disk_warn_pct: parseInt(el.querySelector('#ret-warn').value, 10) || 80
              }
            }
          }).then(function () { toast('数据保留策略已保存', 'ok'); load(); })
            .catch(function (err) { toast('保存失败: ' + err.message, 'err'); });
        };
        var ms = el.querySelector('#mnt-site');
        if (ms) ms.onchange = function () { st.siteID = ms.value; load(); };
        el.querySelector('#mnt-save').onclick = function () {
          if (!st.siteID) return;
          apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/maintenance', {
            method: 'PUT',
            body: {
              enabled: el.querySelector('#mnt-en').checked,
              mode: el.querySelector('#mnt-mode').value,
              ttl_minutes: parseInt(el.querySelector('#mnt-ttl').value, 10) || 120,
              reason: el.querySelector('#mnt-reason').value.trim(),
              confirm: true
            }
          }).then(function () { toast('维护模式已更新', 'ok'); load(); })
            .catch(function (err) { toast('更新失败: ' + err.message, 'err'); });
        };
      }
      load();
    }
  };
})(window, document);
