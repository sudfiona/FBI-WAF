/* ============================================================================
   FBI-WAF 控制台 · 17C.8 自定义规则引擎页面（custom_rules.js）
   ----------------------------------------------------------------------------
   路由：#/custom-rules
   功能：
     1) 全局 / 站点级自定义规则列表、命中统计、冲突告警、上移/下移排序、JSON 导入导出
     2) AND/OR 多条件组可视化编辑器（支持 14 类匹配对象 + 14 种操作符 + 9 种动作）
     3) 沙箱测试（POST /api/v1/custom-rules/test，无副作用实时预览命中链路）
     4) 惩罚列表与一键解封（GET /api/v1/custom-rules/penalties + POST /unban）
   无外部依赖与外链；复用 ui.js 组件与 app.css 设计令牌。
   ========================================================================== */
(function (w, d) {
  'use strict';

  var UI = w.UI || {};
  var E = UI.esc || function (s) { return String(s == null ? '' : s); };
  var P = w.PAGES || (w.PAGES = {});
  var NAV = w.NAV || [];
  var NAVMAP = w.NAVMAP || {};

  function registerNav() {
    var exists = false;
    var rulesGroup = null;
    var rulesIdx = -1;
    for (var i = 0; i < NAV.length; i++) {
      var items = NAV[i].items || [];
      for (var j = 0; j < items.length; j++) {
        if (items[j].k === 'custom-rules') {
          delete items[j].todo;
          exists = true;
        }
        if (items[j].k === 'rules') {
          rulesGroup = items;
          rulesIdx = j;
        }
      }
    }
    if (!exists) {
      var item = { k: 'custom-rules', t: '自定义规则', icon: 'shield' };
      if (rulesGroup && rulesIdx >= 0) {
        rulesGroup.splice(rulesIdx + 1, 0, item);
      } else if (NAV.length > 0 && NAV[0].items) {
        NAV[0].items.push(item);
      }
      NAVMAP['custom-rules'] = item;
    }
  }
  registerNav();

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
        if (raw) {
          try { parsed = JSON.parse(raw); } catch (e) { parsed = null; }
        }
        if (!res.ok || (parsed && typeof parsed.code === 'number' && parsed.code !== 0 && parsed.code !== 200)) {
          var msg = (parsed && (parsed.msg || parsed.error)) || ('HTTP ' + res.status);
          throw new Error(msg);
        }
        return parsed && parsed.data !== undefined ? parsed.data : parsed;
      });
    });
  }
  function toast(msg, kind) {
    if (UI.toast) UI.toast(msg, kind || 'ok');
  }

  var RULE_TYPES = [
    { v: 'block', l: '拦截 (block)' },
    { v: 'blacklist', l: '黑名单 (blacklist)' },
    { v: 'whitelist', l: '白名单 (whitelist)' },
    { v: 'allow', l: '显式放行 (allow)' },
    { v: 'penalty', l: '惩罚封禁 (penalty)' },
    { v: 'challenge', l: '人机验证 (challenge)' },
    { v: 'auth', l: '身份认证 (auth)' },
    { v: 'redirect', l: '重定向 (redirect)' },
    { v: 'log', l: '仅记录 (log)' }
  ];
  var FIELDS = [
    { v: 'path', l: 'URL 路径' },
    { v: 'host', l: 'Host' },
    { v: 'method', l: '请求方法' },
    { v: 'ip', l: '源 IP' },
    { v: 'geo', l: '地理位置' },
    { v: 'header', l: '请求头 (Header)' },
    { v: 'query', l: 'GET 参数' },
    { v: 'post', l: 'POST 参数' },
    { v: 'cookie', l: 'Cookie' },
    { v: 'body', l: 'Body' },
    { v: 'ja4', l: 'JA4 指纹' },
    { v: 'session', l: '会话 ID' },
    { v: 'site', l: '站点 ID' },
    { v: 'time', l: '时段 (HH:MM)' }
  ];
  var OPS = [
    { v: 'eq', l: '等于' },
    { v: 'neq', l: '不等于' },
    { v: 'prefix', l: '前缀匹配' },
    { v: 'contains', l: '包含' },
    { v: 'not_contains', l: '不包含' },
    { v: 'regex', l: '正则 (ReDoS 防护)' },
    { v: 'exists', l: '存在' },
    { v: 'not_exists', l: '不存在' },
    { v: 'cidr', l: 'CIDR/范围' },
    { v: 'in', l: '在列表中' },
    { v: 'not_in', l: '不在列表中' },
    { v: 'gt', l: '大于' },
    { v: 'lt', l: '小于' },
    { v: 'between', l: '区间' }
  ];

  function optHTML(list, cur) {
    return list.map(function (it) {
      return '<option value="' + E(it.v) + '"' + (it.v === cur ? ' selected' : '') + '>' + E(it.l) + '</option>';
    }).join('');
  }

  function formatGroupsSummary(groups) {
    if (!groups || !groups.length) return '-';
    return groups.map(function (g) {
      var conds = (g.conditions || []).map(function (c) {
        var k = c.key ? ('[' + c.key + ']') : '';
        var val = c.value || (c.values && c.values.join(',')) || '';
        return c.field + k + ' ' + c.op + (val ? (' ' + val) : '');
      });
      return '(' + conds.join(' AND ') + ')';
    }).join(' OR ');
  }

  function newBlankRule(order) {
    return {
      id: 'cr_' + Date.now().toString(36),
      name: '',
      enabled: true,
      observe_only: false,
      type: 'block',
      order: order || 1,
      status_code: 403,
      penalty_ttl_sec: 600,
      redirect_url: '',
      redirect_allowed_hosts: [],
      remark: '',
      condition_groups: [{ conditions: [{ field: 'path', key: '', op: 'prefix', value: '/admin', ignore_case: false }] }]
    };
  }

  P['custom-rules'] = {
    title: '自定义规则引擎',
    sub: '17C.8 多条件 AND/OR 编排、动作全集、冲突检测、沙箱测试与惩罚列表',
    mount: function (el, ctx) {
      var st = ctx.state || {};
      if (!st.scope) st.scope = 'global';
      if (!st.tab) st.tab = 'rules';
      if (!st.sites) st.sites = [];
      if (!st.rules) st.rules = [];
      if (!st.stats) st.stats = { hits_by_rule: {} };
      if (!st.conflicts) st.conflicts = [];
      if (!st.penalties) st.penalties = [];
      if (!st.sandboxOut) st.sandboxOut = null;
      if (!st.editing) st.editing = null;
      ctx.state = st;

      function rulesEndpoint() {
        return st.scope === 'global'
          ? '/api/v1/custom-rules'
          : '/api/v1/sites/' + encodeURIComponent(st.scope) + '/custom-rules';
      }

      function loadAll() {
        var pSites = apiV1('/api/v1/sites').then(function (data) {
          st.sites = Array.isArray(data) ? data : (data && data.sites) || [];
        }).catch(function () { st.sites = []; });

        var pRules = apiV1(rulesEndpoint()).then(function (data) {
          st.rules = (data && data.rules) || [];
          st.stats = (data && data.stats) || { hits_by_rule: {} };
          st.conflicts = (data && data.conflicts) || [];
        }).catch(function () {
          st.rules = [];
          st.stats = { hits_by_rule: {} };
          st.conflicts = [];
        });

        var penQuery = st.scope === 'global' ? '' : ('?site_id=' + encodeURIComponent(st.scope));
        var pPen = apiV1('/api/v1/custom-rules/penalties' + penQuery).then(function (data) {
          st.penalties = (data && data.items) || [];
        }).catch(function () { st.penalties = []; });

        return Promise.all([pSites, pRules, pPen]).then(render);
      }

      function saveRules(nextRules, msg) {
        return apiV1(rulesEndpoint(), { method: 'PUT', body: { rules: nextRules } }).then(function (data) {
          st.rules = (data && data.rules) || nextRules;
          st.conflicts = (data && data.conflicts) || [];
          st.editing = null;
          toast(msg || '自定义规则已保存并热生效', 'ok');
          render();
        }).catch(function (err) {
          toast('保存失败: ' + err.message, 'err');
        });
      }

      function renderEditor() {
        if (!st.editing) return '';
        var r = st.editing;
        var groupsHTML = (r.condition_groups || []).map(function (g, gi) {
          var condRows = (g.conditions || []).map(function (c, ci) {
            var needKey = (c.field === 'header' || c.field === 'query' || c.field === 'post' || c.field === 'cookie');
            var valStr = c.value || (c.values ? c.values.join(',') : '');
            return '<div class="cr-cond-row" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:6px;align-items:center;">' +
              '<select data-cr="field" data-gi="' + gi + '" data-ci="' + ci + '">' + optHTML(FIELDS, c.field) + '</select>' +
              (needKey ? '<input type="text" placeholder="参数/头名称" data-cr="key" data-gi="' + gi + '" data-ci="' + ci + '" value="' + E(c.key || '') + '" style="width:120px;" />' : '') +
              '<select data-cr="op" data-gi="' + gi + '" data-ci="' + ci + '">' + optHTML(OPS, c.op) + '</select>' +
              '<input type="text" placeholder="匹配值 (多值用逗号)" data-cr="value" data-gi="' + gi + '" data-ci="' + ci + '" value="' + E(valStr) + '" style="flex:1;min-width:140px;" />' +
              '<label style="font-size:12px;"><input type="checkbox" data-cr="ic" data-gi="' + gi + '" data-ci="' + ci + '"' + (c.ignore_case ? ' checked' : '') + ' /> 忽略大小写</label>' +
              '<button type="button" class="btn btn-sm" data-act="delCond" data-gi="' + gi + '" data-ci="' + ci + '">删条件</button>' +
              '</div>';
          }).join('');
          return '<div class="card" style="padding:10px;margin-bottom:8px;border:1px dashed var(--line,#334);">' +
            '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;">' +
            '<strong>条件组 #' + (gi + 1) + '（组内 AND）</strong>' +
            '<div><button type="button" class="btn btn-sm" data-act="addCond" data-gi="' + gi + '">+ AND 条件</button> ' +
            (r.condition_groups.length > 1 ? '<button type="button" class="btn btn-sm" data-act="delGroup" data-gi="' + gi + '">删组</button>' : '') +
            '</div></div>' + condRows + '</div>';
        }).join('<div style="text-align:center;font-size:12px;opacity:.7;margin:4px 0;">— OR —</div>');

        return '<div class="card" style="padding:16px;margin-bottom:16px;border:1px solid var(--brand,#3b82f6);">' +
          '<h3 style="margin-top:0;">' + (st.editingIsNew ? '新建自定义规则' : '编辑自定义规则: ' + E(r.id)) + '</h3>' +
          '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:10px;margin-bottom:12px;">' +
            '<label>规则 ID<input type="text" id="cr-ed-id" value="' + E(r.id) + '" /></label>' +
            '<label>规则名称<input type="text" id="cr-ed-name" value="' + E(r.name) + '" placeholder="如：拦截后台调试头" /></label>' +
            '<label>动作类型<select id="cr-ed-type">' + optHTML(RULE_TYPES, r.type) + '</select></label>' +
            '<label>优先级 Order<input type="number" id="cr-ed-order" value="' + E(r.order) + '" /></label>' +
            '<label>拦截状态码<input type="number" id="cr-ed-status" value="' + E(r.status_code || 403) + '" /></label>' +
            '<label>惩罚 TTL(秒)<input type="number" id="cr-ed-ttl" value="' + E(r.penalty_ttl_sec || 600) + '" /></label>' +
            '<label>重定向目标<input type="text" id="cr-ed-redir" value="' + E(r.redirect_url || '') + '" placeholder="/login 或白名单 URL" /></label>' +
            '<label>重定向允许域名<input type="text" id="cr-ed-rhosts" value="' + E((r.redirect_allowed_hosts || []).join(',')) + '" placeholder="逗号分隔" /></label>' +
          '</div>' +
          '<div style="display:flex;gap:16px;margin-bottom:12px;">' +
            '<label><input type="checkbox" id="cr-ed-enabled"' + (r.enabled ? ' checked' : '') + ' /> 启用规则</label>' +
            '<label><input type="checkbox" id="cr-ed-obs"' + (r.observe_only ? ' checked' : '') + ' /> 仅观察 (Observe Only)</label>' +
          '</div>' +
          '<div style="margin-bottom:10px;">' + groupsHTML +
            '<button type="button" class="btn btn-sm" data-act="addGroup">+ 添加 OR 条件组</button>' +
          '</div>' +
          '<div style="display:flex;gap:8px;justify-content:flex-end;">' +
            '<button type="button" class="btn" data-act="cancelEdit">取消</button>' +
            '<button type="button" class="btn btn-primary" data-act="commitEdit">保存规则</button>' +
          '</div></div>';
      }

      function renderRulesTab() {
        var conflictHTML = '';
        if (st.conflicts && st.conflicts.length > 0) {
          conflictHTML = '<div class="card" style="padding:10px 14px;margin-bottom:12px;border-left:4px solid #f59e0b;">' +
            '<strong>检测到 ' + st.conflicts.length + ' 项规则冲突：</strong><ul style="margin:6px 0 0 18px;">' +
            st.conflicts.map(function (c) { return '<li>' + E(c.summary) + '</li>'; }).join('') +
            '</ul></div>';
        }
        var rows = (st.rules || []).map(function (r, idx) {
          var hits = (st.stats && st.stats.hits_by_rule && st.stats.hits_by_rule[r.id]) || 0;
          return '<tr>' +
            '<td>' + E(r.order) + '</td>' +
            '<td><strong>' + E(r.name) + '</strong><div style="font-size:11px;opacity:.7;">' + E(r.id) + ' · v' + E(r.version || 1) + '</div></td>' +
            '<td><span class="tag">' + E(r.type) + (r.observe_only ? ' (观察)' : '') + '</span></td>' +
            '<td style="font-size:12px;max-width:340px;word-break:break-all;">' + E(formatGroupsSummary(r.condition_groups)) + '</td>' +
            '<td>' + E(hits) + '</td>' +
            '<td><button type="button" class="btn btn-sm" data-act="toggleRule" data-idx="' + idx + '">' + (r.enabled ? '已启用' : '已停用') + '</button></td>' +
            '<td style="white-space:nowrap;">' +
              '<button type="button" class="btn btn-sm" data-act="moveUp" data-idx="' + idx + '">上移</button> ' +
              '<button type="button" class="btn btn-sm" data-act="moveDown" data-idx="' + idx + '">下移</button> ' +
              '<button type="button" class="btn btn-sm" data-act="editRule" data-idx="' + idx + '">编辑</button> ' +
              '<button type="button" class="btn btn-sm" data-act="deleteRule" data-idx="' + idx + '">删除</button>' +
            '</td></tr>';
        }).join('');

        return renderEditor() + conflictHTML +
          '<div class="card" style="padding:14px;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px;">' +
            '<strong>自定义规则列表（共 ' + st.rules.length + ' 条）</strong>' +
            '<div style="display:flex;gap:8px;">' +
              '<button type="button" class="btn btn-primary btn-sm" data-act="newRule">+ 新建规则</button>' +
              '<button type="button" class="btn btn-sm" data-act="exportJSON">导出 JSON</button>' +
              '<button type="button" class="btn btn-sm" data-act="importJSON">导入 JSON</button>' +
            '</div>' +
          '</div>' +
          '<table class="tbl"><thead><tr><th>顺序</th><th>名称 / ID</th><th>动作</th><th>AND/OR 条件</th><th>命中</th><th>状态</th><th>操作</th></tr></thead>' +
          '<tbody>' + (rows || '<tr><td colspan="7" style="text-align:center;opacity:.6;">暂无自定义规则</td></tr>') + '</tbody></table>' +
          '</div>';
      }

      function renderSandboxTab() {
        var outHTML = '';
        if (st.sandboxOut) {
          var fd = st.sandboxOut.final_decision || {};
          var traces = (st.sandboxOut.traces || []).map(function (tr) {
            return '<tr><td>' + E(tr.rule_name) + ' (' + E(tr.rule_id) + ')</td><td>' + E(tr.type) + '</td>' +
              '<td>' + (tr.matched ? '<strong style="color:#10b981;">命中 (组 #' + (tr.matched_group_index + 1) + ')</strong>' : '未命中') + '</td>' +
              '<td style="font-size:12px;">' + E((tr.matched_conditions || []).join(' ; ')) + '</td></tr>';
          }).join('');
          outHTML = '<div class="card" style="padding:14px;margin-top:12px;">' +
            '<h4>沙箱裁决预览：' + (fd.matched ? ('命中 [' + E(fd.rule_name) + '] -> 动作 ' + E(fd.type)) : '未命中（放行进入后续检测）') + '</h4>' +
            '<table class="tbl"><thead><tr><th>规则</th><th>类型</th><th>结果</th><th>命中条件明细</th></tr></thead><tbody>' + traces + '</tbody></table>' +
            '</div>';
        }
        return '<div class="card" style="padding:14px;">' +
          '<h3 style="margin-top:0;">沙箱测试（不计入真实命中、不触发封禁）</h3>' +
          '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:10px;">' +
            '<label>Method<input id="sb-method" value="GET" /></label>' +
            '<label>Host<input id="sb-host" value="demo.test" /></label>' +
            '<label>Path<input id="sb-path" value="/admin/login" /></label>' +
            '<label>Query<input id="sb-query" value="debug=1" /></label>' +
            '<label>Client IP<input id="sb-ip" value="198.51.100.10" /></label>' +
            '<label>Geo Country<input id="sb-geo" value="CN" /></label>' +
            '<label>JA4<input id="sb-ja4" value="" /></label>' +
            '<label>Header (K:V)<input id="sb-hdr" value="X-Debug: 1" /></label>' +
          '</div>' +
          '<label style="display:block;margin-top:10px;">Body<textarea id="sb-body" rows="2" style="width:100%;"></textarea></label>' +
          '<div style="margin-top:10px;"><button type="button" class="btn btn-primary" data-act="runSandbox">运行沙箱测试</button></div>' +
          '</div>' + outHTML;
      }

      function renderPenaltiesTab() {
        var rows = (st.penalties || []).map(function (p) {
          return '<tr><td><code>' + E(p.ip) + '</code></td><td>' + E(p.site_id || '全局') + '</td>' +
            '<td>' + E(p.rule_name) + ' (' + E(p.rule_id) + ')</td><td>' + E(p.hit_count) + '</td>' +
            '<td>' + E(p.expires_at) + '</td>' +
            '<td><button type="button" class="btn btn-sm" data-act="unbanOne" data-key="' + E(p.key) + '">解封</button></td></tr>';
        }).join('');
        return '<div class="card" style="padding:14px;">' +
          '<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">' +
            '<strong>当前生效惩罚列表（共 ' + st.penalties.length + ' 条）</strong>' +
            '<button type="button" class="btn btn-sm" data-act="unbanAll">一键清空惩罚列表</button>' +
          '</div>' +
          '<table class="tbl"><thead><tr><th>IP / IPv6 /64</th><th>站点</th><th>触发规则</th><th>命中次数</th><th>到期时间</th><th>操作</th></tr></thead>' +
          '<tbody>' + (rows || '<tr><td colspan="6" style="text-align:center;opacity:.6;">暂无生效惩罚条目</td></tr>') + '</tbody></table>' +
          '</div>';
      }

      function render() {
        var siteOpts = '<option value="global"' + (st.scope === 'global' ? ' selected' : '') + '>全局自定义规则</option>' +
          (st.sites || []).map(function (s) {
            return '<option value="' + E(s.id) + '"' + (st.scope === s.id ? ' selected' : '') + '>站点：' + E(s.name || s.id) + '</option>';
          }).join('');

        el.innerHTML =
          '<div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:12px;">' +
            '<div style="display:flex;gap:8px;align-items:center;">' +
              '<label>作用域：<select id="cr-scope">' + siteOpts + '</select></label>' +
              '<button type="button" class="btn btn-sm" data-act="refresh">刷新</button>' +
            '</div>' +
            '<div style="display:flex;gap:6px;">' +
              '<button type="button" class="btn btn-sm' + (st.tab === 'rules' ? ' btn-primary' : '') + '" data-act="tab" data-tab="rules">规则列表 (' + st.rules.length + ')</button>' +
              '<button type="button" class="btn btn-sm' + (st.tab === 'sandbox' ? ' btn-primary' : '') + '" data-act="tab" data-tab="sandbox">沙箱测试</button>' +
              '<button type="button" class="btn btn-sm' + (st.tab === 'penalties' ? ' btn-primary' : '') + '" data-act="tab" data-tab="penalties">惩罚列表 (' + st.penalties.length + ')</button>' +
            '</div>' +
          '</div>' +
          (st.tab === 'rules' ? renderRulesTab() : (st.tab === 'sandbox' ? renderSandboxTab() : renderPenaltiesTab()));

        bindEvents();
      }

      function syncEditorFromDOM() {
        if (!st.editing) return;
        var r = st.editing;
        var g = function (id) { return el.querySelector('#' + id); };
        if (g('cr-ed-id')) r.id = g('cr-ed-id').value.trim();
        if (g('cr-ed-name')) r.name = g('cr-ed-name').value.trim();
        if (g('cr-ed-type')) r.type = g('cr-ed-type').value;
        if (g('cr-ed-order')) r.order = parseInt(g('cr-ed-order').value, 10) || 1;
        if (g('cr-ed-status')) r.status_code = parseInt(g('cr-ed-status').value, 10) || 403;
        if (g('cr-ed-ttl')) r.penalty_ttl_sec = parseInt(g('cr-ed-ttl').value, 10) || 600;
        if (g('cr-ed-redir')) r.redirect_url = g('cr-ed-redir').value.trim();
        if (g('cr-ed-rhosts')) {
          var rawH = g('cr-ed-rhosts').value.trim();
          r.redirect_allowed_hosts = rawH ? rawH.split(',').map(function (x) { return x.trim(); }).filter(Boolean) : [];
        }
        if (g('cr-ed-enabled')) r.enabled = !!g('cr-ed-enabled').checked;
        if (g('cr-ed-obs')) r.observe_only = !!g('cr-ed-obs').checked;

        var inputs = el.querySelectorAll('[data-cr]');
        for (var i = 0; i < inputs.length; i++) {
          var node = inputs[i];
          var gi = parseInt(node.getAttribute('data-gi'), 10);
          var ci = parseInt(node.getAttribute('data-ci'), 10);
          var c = r.condition_groups[gi] && r.condition_groups[gi].conditions[ci];
          if (!c) continue;
          var kind = node.getAttribute('data-cr');
          if (kind === 'field') c.field = node.value;
          if (kind === 'key') c.key = node.value.trim();
          if (kind === 'op') c.op = node.value;
          if (kind === 'ic') c.ignore_case = !!node.checked;
          if (kind === 'value') {
            var v = node.value.trim();
            if (c.op === 'in' || c.op === 'not_in' || c.op === 'cidr') {
              c.values = v ? v.split(',').map(function (x) { return x.trim(); }).filter(Boolean) : [];
              c.value = '';
            } else {
              c.value = v;
              c.values = [];
            }
          }
        }
      }

      function bindEvents() {
        var scopeSel = el.querySelector('#cr-scope');
        if (scopeSel) {
          scopeSel.onchange = function () {
            st.scope = scopeSel.value;
            st.editing = null;
            loadAll();
          };
        }
        var fieldSels = el.querySelectorAll('[data-cr="field"]');
        for (var k = 0; k < fieldSels.length; k++) {
          fieldSels[k].onchange = function () { syncEditorFromDOM(); render(); };
        }
        el.onclick = function (ev) {
          var btn = ev.target.closest ? ev.target.closest('[data-act]') : null;
          if (!btn) return;
          var act = btn.getAttribute('data-act');
          if (act === 'refresh') { loadAll(); return; }
          if (act === 'tab') { st.tab = btn.getAttribute('data-tab'); render(); return; }
          if (act === 'newRule') {
            st.editing = newBlankRule(st.rules.length + 1);
            st.editingIsNew = true;
            render();
            return;
          }
          if (act === 'editRule') {
            var idx = parseInt(btn.getAttribute('data-idx'), 10);
            st.editing = JSON.parse(JSON.stringify(st.rules[idx]));
            st.editingIdx = idx;
            st.editingIsNew = false;
            render();
            return;
          }
          if (act === 'cancelEdit') { st.editing = null; render(); return; }
          if (act === 'addGroup') {
            syncEditorFromDOM();
            st.editing.condition_groups.push({ conditions: [{ field: 'path', key: '', op: 'prefix', value: '/' }] });
            render();
            return;
          }
          if (act === 'delGroup') {
            syncEditorFromDOM();
            st.editing.condition_groups.splice(parseInt(btn.getAttribute('data-gi'), 10), 1);
            render();
            return;
          }
          if (act === 'addCond') {
            syncEditorFromDOM();
            var gi = parseInt(btn.getAttribute('data-gi'), 10);
            st.editing.condition_groups[gi].conditions.push({ field: 'header', key: 'User-Agent', op: 'contains', value: '' });
            render();
            return;
          }
          if (act === 'delCond') {
            syncEditorFromDOM();
            var gi2 = parseInt(btn.getAttribute('data-gi'), 10);
            var ci2 = parseInt(btn.getAttribute('data-ci'), 10);
            if (st.editing.condition_groups[gi2].conditions.length > 1) {
              st.editing.condition_groups[gi2].conditions.splice(ci2, 1);
            }
            render();
            return;
          }
          if (act === 'commitEdit') {
            syncEditorFromDOM();
            var next = st.rules.slice();
            if (st.editingIsNew) next.push(st.editing); else next[st.editingIdx] = st.editing;
            saveRules(next, '规则已保存');
            return;
          }
          if (act === 'toggleRule') {
            var ti = parseInt(btn.getAttribute('data-idx'), 10);
            var nextT = JSON.parse(JSON.stringify(st.rules));
            nextT[ti].enabled = !nextT[ti].enabled;
            saveRules(nextT, nextT[ti].enabled ? '规则已启用' : '规则已停用');
            return;
          }
          if (act === 'deleteRule') {
            var di = parseInt(btn.getAttribute('data-idx'), 10);
            var nextD = st.rules.slice();
            nextD.splice(di, 1);
            saveRules(nextD, '规则已删除');
            return;
          }
          if (act === 'moveUp' || act === 'moveDown') {
            var mi = parseInt(btn.getAttribute('data-idx'), 10);
            var swap = act === 'moveUp' ? mi - 1 : mi + 1;
            if (swap < 0 || swap >= st.rules.length) return;
            var ids = st.rules.map(function (x) { return x.id; });
            var tmp = ids[mi]; ids[mi] = ids[swap]; ids[swap] = tmp;
            apiV1(rulesEndpoint() + '/reorder', { method: 'POST', body: { order: ids } }).then(function () {
              toast('规则优先级已调整', 'ok');
              loadAll();
            }).catch(function (err) { toast('排序失败: ' + err.message, 'err'); });
            return;
          }
          if (act === 'exportJSON') {
            var txt = JSON.stringify({ rules: st.rules }, null, 2);
            if (w.navigator && w.navigator.clipboard) {
              w.navigator.clipboard.writeText(txt).then(function () { toast('已复制规则 JSON 到剪贴板', 'ok'); });
            } else {
              w.prompt('复制规则 JSON：', txt);
            }
            return;
          }
          if (act === 'importJSON') {
            var raw = w.prompt('粘贴规则 JSON（格式：{"rules":[...]}）：');
            if (!raw) return;
            try {
              var obj = JSON.parse(raw);
              var arr = Array.isArray(obj) ? obj : obj.rules;
              if (!Array.isArray(arr)) throw new Error('JSON 须包含 rules 数组');
              saveRules(arr, '导入成功');
            } catch (e) {
              toast('导入失败: ' + e.message, 'err');
            }
            return;
          }
          if (act === 'runSandbox') {
            var hdrObj = {};
            var rawHdr = (el.querySelector('#sb-hdr') && el.querySelector('#sb-hdr').value) || '';
            if (rawHdr.indexOf(':') > 0) {
              var parts = rawHdr.split(':');
              hdrObj[parts[0].trim()] = parts.slice(1).join(':').trim();
            }
            apiV1('/api/v1/custom-rules/test', {
              method: 'POST',
              body: {
                site_id: st.scope === 'global' ? '' : st.scope,
                method: (el.querySelector('#sb-method') && el.querySelector('#sb-method').value) || 'GET',
                host: (el.querySelector('#sb-host') && el.querySelector('#sb-host').value) || '',
                path: (el.querySelector('#sb-path') && el.querySelector('#sb-path').value) || '/',
                query: (el.querySelector('#sb-query') && el.querySelector('#sb-query').value) || '',
                client_ip: (el.querySelector('#sb-ip') && el.querySelector('#sb-ip').value) || '',
                geo_country: (el.querySelector('#sb-geo') && el.querySelector('#sb-geo').value) || '',
                ja4: (el.querySelector('#sb-ja4') && el.querySelector('#sb-ja4').value) || '',
                headers: hdrObj,
                body: (el.querySelector('#sb-body') && el.querySelector('#sb-body').value) || ''
              }
            }).then(function (data) {
              st.sandboxOut = data;
              render();
            }).catch(function (err) { toast('沙箱测试失败: ' + err.message, 'err'); });
            return;
          }
          if (act === 'unbanOne') {
            var key = btn.getAttribute('data-key');
            apiV1('/api/v1/custom-rules/penalties/unban', { method: 'POST', body: { key: key } }).then(function () {
              toast('已解封该惩罚条目', 'ok');
              loadAll();
            }).catch(function (err) { toast('解封失败: ' + err.message, 'err'); });
            return;
          }
          if (act === 'unbanAll') {
            apiV1('/api/v1/custom-rules/penalties/unban', {
              method: 'POST',
              body: { site_id: st.scope === 'global' ? '' : st.scope, all: true, confirm: true }
            }).then(function () {
              toast('已清空惩罚列表', 'ok');
              loadAll();
            }).catch(function (err) { toast('清空失败: ' + err.message, 'err'); });
          }
        };
      }

      loadAll();
    }
  };
})(window, document);
