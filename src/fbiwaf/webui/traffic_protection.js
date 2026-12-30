/* ============================================================================
   FBI-WAF 控制台 · 17C 核心流量防护页面（traffic_protection.js）
   ----------------------------------------------------------------------------
   为以下三个 17C 模块提供可视化配置、实时统计与运维动作，直接对接 /api/v1 接口：
     1) #/waiting  — 17C.2 等候室（Waiting Room）+ 实时统计 + 一键清空排队
     2) #/limit    — 17C.3/17B.14 高级频率限制 / 单 URL CC + 日志 + 一键解封
     3) #/replay   — 17C.4 请求防重放 + 实时统计
   无外部依赖，复用 ui.js 组件与 app.css 设计令牌；演示模式下支持离线交互预览。
   ========================================================================== */
(function (w, d) {
  'use strict';

  var UI = w.UI || {};
  var E = UI.esc || function (s) { return String(s == null ? '' : s); };
  var P = w.PAGES || (w.PAGES = {});
  var NAV = w.NAV || [];
  var NAVMAP = w.NAVMAP || {};

  /* ---------- 注册/激活侧栏菜单 ---------- */
  function registerNav() {
    for (var i = 0; i < NAV.length; i++) {
      var items = NAV[i].items || [];
      var waitingIdx = -1;
      var hasReplay = false;
      for (var j = 0; j < items.length; j++) {
        if (items[j].k === 'limit' || items[j].k === 'waiting') {
          delete items[j].todo;
        }
        if (items[j].k === 'waiting') waitingIdx = j;
        if (items[j].k === 'replay') {
          delete items[j].todo;
          hasReplay = true;
        }
      }
      if (waitingIdx >= 0 && !hasReplay) {
        var replayItem = { k: 'replay', t: '请求防重放', icon: 'undo' };
        items.splice(waitingIdx + 1, 0, replayItem);
        NAVMAP.replay = replayItem;
      }
    }
    if (NAVMAP.limit) delete NAVMAP.limit.todo;
    if (NAVMAP.waiting) delete NAVMAP.waiting.todo;
  }
  registerNav();

  /* ---------- /api/v1 请求封装 ---------- */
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
    var init = {
      method: opts.method || 'GET',
      credentials: 'same-origin',
      headers: headers
    };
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
        if (!res.ok || (parsed && typeof parsed.code === 'number' && parsed.code !== 0)) {
          var msg = (parsed && (parsed.msg || parsed.error || parsed.message)) || ('HTTP ' + res.status);
          var err = new Error(msg);
          err.status = res.status;
          throw err;
        }
        if (parsed && Object.prototype.hasOwnProperty.call(parsed, 'data')) {
          return parsed.data;
        }
        return parsed;
      });
    });
  }

  function isDemo() {
    return w.App && w.App.mode === 'demo';
  }

  function pageNote() {
    return (w.App && typeof w.App.banner === 'function') ? w.App.banner() : '';
  }

  function hd(title, sub, right) {
    return '<div class="page-hd"><div><h1>' + E(title) + '</h1>' +
      (sub ? '<p>' + E(sub) + '</p>' : '') + '</div>' +
      '<span class="spacer"></span>' + (right || '') + '</div>';
  }

  function fld(id, label, ctl, hint) {
    return '<div class="field"><label for="' + id + '">' + E(label) + '</label>' + ctl +
      (hint ? '<span class="hint">' + E(hint) + '</span>' : '') + '</div>';
  }

  function swRow(id, label, checked, hint) {
    return '<div class="sw-row"><label class="sw"><input type="checkbox" id="' + id + '"' +
      (checked ? ' checked' : '') + '><span class="track"></span><span class="sw-label">' +
      E(label) + '</span></label>' + (hint ? '<span class="muted" style="font-size:11.5px">' + E(hint) + '</span>' : '') + '</div>';
  }

  function splitLines(raw) {
    return String(raw || '').split(/[\r\n,]+/).map(function (s) { return s.trim(); }).filter(Boolean);
  }

  function joinLines(arr) {
    return Array.isArray(arr) ? arr.join('\n') : '';
  }

  function intVal(host, id, fallback) {
    var el = host.querySelector('#' + id);
    if (!el) return fallback;
    var n = parseInt(String(el.value || '').trim(), 10);
    return isNaN(n) ? fallback : n;
  }

  function strVal(host, id) {
    var el = host.querySelector('#' + id);
    return el ? String(el.value || '').trim() : '';
  }

  function boolVal(host, id) {
    var el = host.querySelector('#' + id);
    return !!(el && el.checked);
  }

  function fmtTime(iso) {
    if (!iso) return '-';
    var dt = new Date(iso);
    if (isNaN(dt.getTime())) return String(iso);
    function pad(n) { return n < 10 ? '0' + n : '' + n; }
    return dt.getFullYear() + '-' + pad(dt.getMonth() + 1) + '-' + pad(dt.getDate()) + ' ' +
      pad(dt.getHours()) + ':' + pad(dt.getMinutes()) + ':' + pad(dt.getSeconds());
  }

  function actionTag(action) {
    var map = {
      throttle: { cls: 'err', txt: '限速 (throttle)' },
      ban: { cls: 'err', txt: '封禁 (ban)' },
      block: { cls: 'err', txt: '拦截 (block)' },
      challenge: { cls: 'warn', txt: '人机验证 (challenge)' },
      observe: { cls: 'info', txt: '仅观察 (observe)' }
    };
    var it = map[action] || { cls: 'mute', txt: action || '-' };
    return '<span class="tag ' + it.cls + '">' + E(it.txt) + '</span>';
  }

  function statusTag(st) {
    if (st === 'active') return '<span class="tag err">生效中</span>';
    if (st === 'unbanned') return '<span class="tag ok">已解封</span>';
    if (st === 'expired') return '<span class="tag mute">已过期</span>';
    return '<span class="tag mute">' + E(st || '-') + '</span>';
  }

  /* ---------- 离线演示内存态（仅在演示模式启用） ---------- */
  var DEMO_STATE = {
    waiting: {},
    rateLimitGlobal: {
      enabled: true,
      observe_only: false,
      ipv6_prefix_len: 64,
      max_ban_entries: 10000,
      max_ban_ttl_sec: 86400,
      rules: [
        {
          id: 'rl-global-1',
          name: '全局高频异常防护',
          enabled: true,
          dimension: 'ip',
          window_sec: 60,
          threshold: 300,
          action: 'challenge',
          action_ttl_sec: 300
        }
      ]
    },
    rateLimitSites: {},
    rateLogs: [
      {
        id: 'log-demo-1',
        site_id: 's-1',
        rule_name: '登录接口阶梯限频',
        ip: '203.0.113.42',
        path: '/api/login',
        action: 'ban',
        detail: '60s 内命中 28 次，触发临时封禁 600s',
        hits: 14,
        started_at: new Date(Date.now() - 120000).toISOString(),
        expires_at: new Date(Date.now() + 480000).toISOString(),
        status: 'active'
      },
      {
        id: 'log-demo-2',
        site_id: 's-1',
        rule_name: '短信验证码单 URL CC',
        ip: '2001:db8:abcd:1::/64',
        path: '/api/sms/send',
        action: 'challenge',
        detail: '60s 内命中 6 次，触发人机验证',
        hits: 3,
        started_at: new Date(Date.now() - 300000).toISOString(),
        expires_at: new Date(Date.now() + 120000).toISOString(),
        status: 'active'
      }
    ],
    replay: {}
  };

  function getDemoWaiting(siteID) {
    if (!DEMO_STATE.waiting[siteID]) {
      DEMO_STATE.waiting[siteID] = {
        config: {
          enabled: true,
          max_active_sessions: 200,
          active_timeout_sec: 180,
          admit_rate_per_sec: 10,
          max_queue_size: 2000,
          max_wait_sec: 600,
          per_ip_max_sessions: 5,
          queue_poll_interval_sec: 3,
          session_cookie_name: 'fbi_wr_session',
          scope_paths: ['/checkout*', '/flash-sale/*'],
          exempt_paths: ['/static/*', '/healthz'],
          exempt_ips: ['127.0.0.1'],
          bypass_verified_bots: true,
          observe_only: false,
          bind_ua: false
        },
        stats: {
          site_id: siteID,
          enabled: true,
          observe_only: false,
          active_count: 148,
          max_active_sessions: 200,
          queued_count: 37,
          max_queue_size: 2000,
          peak_active: 200,
          admitted_total: 4215,
          queued_total: 612,
          timeout_total: 4,
          rejected_total: 0,
          bypass_total: 890,
          forged_total: 3,
          drained_total: 0,
          average_wait_sec: 14
        }
      };
    }
    return DEMO_STATE.waiting[siteID];
  }

  function getDemoRateLimitSite(siteID) {
    if (!DEMO_STATE.rateLimitSites[siteID]) {
      DEMO_STATE.rateLimitSites[siteID] = {
        enabled: true,
        observe_only: false,
        ipv6_prefix_len: 64,
        max_ban_entries: 10000,
        max_ban_ttl_sec: 86400,
        rules: [
          {
            id: 'rl-login',
            name: '登录接口阶梯限频',
            enabled: true,
            path_match: 'exact',
            path_pattern: '/api/login',
            dimension: 'ip+path',
            window_sec: 60,
            threshold: 10,
            action: 'challenge',
            action_ttl_sec: 180,
            staircase: [
              { window_sec: 60, threshold: 10, action: 'challenge', action_ttl_sec: 180 },
              { window_sec: 60, threshold: 25, action: 'ban', action_ttl_sec: 600 }
            ]
          },
          {
            id: 'rl-sms',
            name: '短信验证码单 URL CC',
            enabled: true,
            path_match: 'prefix',
            path_pattern: '/api/sms/',
            dimension: 'ip+path',
            window_sec: 60,
            threshold: 5,
            action: 'block',
            action_ttl_sec: 300
          }
        ]
      };
    }
    return DEMO_STATE.rateLimitSites[siteID];
  }

  function getDemoReplay(siteID) {
    if (!DEMO_STATE.replay[siteID]) {
      DEMO_STATE.replay[siteID] = {
        config: {
          enabled: true,
          methods: ['POST', 'PUT', 'PATCH', 'DELETE'],
          nonce_ttl_sec: 300,
          grace_window_ms: 2000,
          compat_mode: 'observe',
          inject_mode: 'auto',
          scope_paths: ['/api/order*', '/checkout*'],
          exempt_paths: ['/api/webhook/*'],
          max_store_entries: 100000
        },
        stats: {
          enabled: true,
          active_nonces: 1284,
          issued_total: 18420,
          valid_total: 16910,
          grace_total: 47,
          replay_total: 19,
          missing_total: 6,
          evicted_total: 0
        }
      };
    }
    return DEMO_STATE.replay[siteID];
  }

  async function loadSites() {
    if (isDemo()) {
      var ds = (await w.App.data('sites')) || [];
      return ds.map(function (s) {
        return { id: s.id || s.name, name: s.name || s.id, domains: s.domains || [] };
      });
    }
    var res = await apiV1('/api/v1/sites');
    var list = (res && res.sites) || (Array.isArray(res) ? res : []);
    return list.map(function (s) {
      return { id: s.id || s.name, name: s.name || s.id, domains: s.domains || [] };
    });
  }

  function siteSelectHtml(sites, selectedID, idAttr) {
    if (!sites || !sites.length) {
      return '<select class="select" id="' + idAttr + '" disabled><option>暂无站点</option></select>';
    }
    return '<select class="select" id="' + idAttr + '" data-change-site="1">' +
      sites.map(function (s) {
        var label = s.name + (s.domains && s.domains.length ? ' (' + s.domains[0] + ')' : '');
        return '<option value="' + E(s.id) + '"' + (s.id === selectedID ? ' selected' : '') + '>' + E(label) + '</option>';
      }).join('') + '</select>';
  }

  /* ==========================================================================
     1. 等候室（17C.2）  #/waiting
     ========================================================================== */
  P.waiting = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      if (st.autoRefresh === undefined) st.autoRefresh = false;
      var pollTimer = null;

      function stopPoll() {
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      }
      ctx.onUnmount = stopPoll;

      function startPoll() {
        stopPoll();
        if (!st.autoRefresh || !st.siteID) return;
        pollTimer = setInterval(function () {
          refreshStatsOnly();
        }, 5000);
      }

      function head() {
        var sel = siteSelectHtml(st.sites, st.siteID, 'wr-site');
        return hd('等候室（Waiting Room）',
          '大促/突发高并发下的 FIFO 并发会话排队 · 接口 /api/v1/sites/{id}/waiting-room',
          '<div class="hstack" style="gap:8px;flex-wrap:wrap">' +
            sel +
            '<button class="btn sm" data-act="togglePoll">' + (st.autoRefresh ? '自动刷新：开 (5s)' : '自动刷新：关') + '</button>' +
            '<button class="btn sm" data-act="reload">' + UI.icon('refresh') + ' 刷新</button>' +
            '<button class="btn sm danger" data-act="drain"' + (!st.siteID ? ' disabled' : '') + '>' + UI.icon('play') + ' 一键清空排队</button>' +
          '</div>');
      }

      async function fetchWR(siteID) {
        if (isDemo()) return JSON.parse(JSON.stringify(getDemoWaiting(siteID)));
        return await apiV1('/api/v1/sites/' + encodeURIComponent(siteID) + '/waiting-room');
      }

      async function refreshStatsOnly() {
        if (!st.siteID) return;
        try {
          var stats = isDemo()
            ? JSON.parse(JSON.stringify(getDemoWaiting(st.siteID).stats))
            : await apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/waiting-room/stats');
          st.stats = stats || {};
          var kpiEl = host.querySelector('#wr-kpi-wrap');
          if (kpiEl) kpiEl.innerHTML = renderKPIs(st.stats);
        } catch (e) { /* 静默跳过轮询单次波动 */ }
      }

      function renderKPIs(stats) {
        stats = stats || {};
        var activePct = stats.max_active_sessions ? Math.min(100, Math.round((stats.active_count || 0) * 100 / stats.max_active_sessions)) : 0;
        var queuePct = stats.max_queue_size ? Math.min(100, Math.round((stats.queued_count || 0) * 100 / stats.max_queue_size)) : 0;
        return '<div class="grid kpi">' +
          UI.kpi('当前活跃会话', UI.comma(stats.active_count || 0), '上限 ' + UI.comma(stats.max_active_sessions || 0) + ' · 占用 ' + activePct + '%', 'user') +
          UI.kpi('当前排队人数', UI.comma(stats.queued_count || 0), '队列上限 ' + UI.comma(stats.max_queue_size || 0) + ' · 占用 ' + queuePct + '%', 'clock') +
          UI.kpi('历史峰值活跃', UI.comma(stats.peak_active || 0), '平均等待 ' + (stats.average_wait_sec || 0) + ' 秒', 'chart') +
          UI.kpi('累计放行 / 排队', UI.comma(stats.admitted_total || 0), '入队 ' + UI.comma(stats.queued_total || 0) + ' · 豁免 ' + UI.comma(stats.bypass_total || 0), 'check') +
          UI.kpi('异常与拒绝', UI.comma((stats.timeout_total || 0) + (stats.rejected_total || 0)), '超时 ' + (stats.timeout_total || 0) + ' · 队满 503 ' + (stats.rejected_total || 0), 'alert') +
          UI.kpi('伪造 Cookie / 清空', UI.comma(stats.forged_total || 0), '手工 Drain 释放 ' + UI.comma(stats.drained_total || 0), 'shield') +
        '</div>';
      }

      function draw() {
        if (!st.sites || !st.sites.length) {
          host.innerHTML = head() + pageNote() + UI.empty('暂无可配置站点', '请先在「防护应用」中创建至少一个站点，再为其启用等候室。',
            '<a class="btn primary" href="#/sites">前往防护应用</a>');
          return;
        }
        var c = st.cfg || {};
        var formBody =
          '<div class="banner info" style="margin-bottom:14px">' + UI.icon('clock') +
            '<div><b>执行顺序与安全边界（17C.2）</b><div class="muted">' +
            '等候室仅在 WAF 最终裁决放行后、上游转发前执行，被拦截请求不占槽位；状态轮询 <code>/__fbi_wr/status</code> 自动豁免限频与检测，且不续期活跃超时。' +
            '</div></div></div>' +
          '<div class="form">' +
            '<div class="form-grid-2">' +
              swRow('wr-enabled', '启用等候室', !!c.enabled, '关闭后所有放行请求直接回源') +
              swRow('wr-observe', '仅观察模式（Observe Only）', !!c.observe_only, '记录排队指标但不实际拦截进入排队页') +
              swRow('wr-bindua', 'Cookie 绑定 User-Agent', !!c.bind_ua, '默认仅 HMAC 签名不绑 IP，避免移动网络切换掉队') +
              swRow('wr-bots', '豁免已验证 Good Bot', !!c.bypass_verified_bots, '搜索引擎等可信爬虫直通回源') +
            '</div>' +
            '<div class="form-grid-3">' +
              fld('wr-max-active', '最大并发活跃会话', '<input class="input" id="wr-max-active" type="number" min="1" max="1000000" value="' + E(c.max_active_sessions || 100) + '">', '范围 1–1,000,000') +
              fld('wr-active-timeout', '活跃会话超时（秒）', '<input class="input" id="wr-active-timeout" type="number" min="10" max="3600" value="' + E(c.active_timeout_sec || 180) + '">', '仅业务请求续期，范围 10–3600s') +
              fld('wr-admit-rate', '放行速率（人/秒）', '<input class="input" id="wr-admit-rate" type="number" min="0" max="10000" value="' + E(c.admit_rate_per_sec || 0) + '">', '0 表示按槽位空缺即时放行') +
              fld('wr-max-queue', '最大排队队列容量', '<input class="input" id="wr-max-queue" type="number" min="1" max="100000" value="' + E(c.max_queue_size || 1000) + '">', '超限返回 503，范围 1–100,000') +
              fld('wr-max-wait', '最长排队等待（秒）', '<input class="input" id="wr-max-wait" type="number" min="30" max="7200" value="' + E(c.max_wait_sec || 600) + '">', '超时返回 503，范围 30–7200s') +
              fld('wr-per-ip', '单 IP 最大并发会话', '<input class="input" id="wr-per-ip" type="number" min="1" max="1000" value="' + E(c.per_ip_max_sessions || 5) + '">', '超限淘汰该 IP 最不活跃会话') +
              fld('wr-poll-iv', '前端轮询间隔（秒）', '<input class="input" id="wr-poll-iv" type="number" min="1" max="30" value="' + E(c.queue_poll_interval_sec || 3) + '">', '范围 1–30s') +
              fld('wr-cookie', '会话 Cookie 名称', '<input class="input mono" id="wr-cookie" value="' + E(c.session_cookie_name || 'fbi_wr_session') + '">', '默认 fbi_wr_session') +
            '</div>' +
            '<div class="form-grid-3">' +
              fld('wr-scope', '生效路径（每行一条）', '<textarea class="textarea mono" id="wr-scope" placeholder="留空表示全站生效，支持 * 前缀或 regex:">' + E(joinLines(c.scope_paths)) + '</textarea>', '示例：/checkout*') +
              fld('wr-exempt-paths', '豁免路径（每行一条）', '<textarea class="textarea mono" id="wr-exempt-paths" placeholder="/static/*\n/healthz">' + E(joinLines(c.exempt_paths)) + '</textarea>', '/__fbi_wr/* 与 /.fbiwaf/* 默认豁免') +
              fld('wr-exempt-ips', '豁免 IP / CIDR（每行一条）', '<textarea class="textarea mono" id="wr-exempt-ips" placeholder="127.0.0.1\n10.0.0.0/8">' + E(joinLines(c.exempt_ips)) + '</textarea>', '支持单 IP 与 CIDR 网段') +
            '</div>' +
            '<div class="hstack" style="justify-content:flex-end;gap:8px;margin-top:6px">' +
              '<button class="btn" data-act="reload">重置未保存修改</button>' +
              '<button class="btn primary" data-act="save">' + UI.icon('check') + ' 保存并热加载</button>' +
            '</div>' +
          '</div>';

        host.innerHTML = head() + pageNote() +
          '<div id="wr-kpi-wrap">' + renderKPIs(st.stats) + '</div>' +
          UI.card('等候室策略配置', '站点 ID：' + st.siteID, formBody);

        var sel = host.querySelector('#wr-site');
        if (sel) {
          sel.addEventListener('change', function () {
            st.siteID = sel.value;
            loadSite();
          });
        }
        startPoll();
      }

      act.reload = function () { load(); };
      act.togglePoll = function () {
        st.autoRefresh = !st.autoRefresh;
        draw();
      };

      act.save = async function (el) {
        if (!st.siteID) return;
        var payload = {
          enabled: boolVal(host, 'wr-enabled'),
          observe_only: boolVal(host, 'wr-observe'),
          bind_ua: boolVal(host, 'wr-bindua'),
          bypass_verified_bots: boolVal(host, 'wr-bots'),
          max_active_sessions: intVal(host, 'wr-max-active', 100),
          active_timeout_sec: intVal(host, 'wr-active-timeout', 180),
          admit_rate_per_sec: intVal(host, 'wr-admit-rate', 0),
          max_queue_size: intVal(host, 'wr-max-queue', 1000),
          max_wait_sec: intVal(host, 'wr-max-wait', 600),
          per_ip_max_sessions: intVal(host, 'wr-per-ip', 5),
          queue_poll_interval_sec: intVal(host, 'wr-poll-iv', 3),
          session_cookie_name: strVal(host, 'wr-cookie') || 'fbi_wr_session',
          scope_paths: splitLines(strVal(host, 'wr-scope')),
          exempt_paths: splitLines(strVal(host, 'wr-exempt-paths')),
          exempt_ips: splitLines(strVal(host, 'wr-exempt-ips'))
        };
        if (payload.max_active_sessions < 1 || payload.max_active_sessions > 1000000) {
          UI.toast('最大并发活跃会话必须在 1–1,000,000 之间', 'err'); return;
        }
        if (payload.active_timeout_sec < 10 || payload.active_timeout_sec > 3600) {
          UI.toast('活跃会话超时必须在 10–3600 秒之间', 'err'); return;
        }
        if (payload.max_wait_sec < 30 || payload.max_wait_sec > 7200) {
          UI.toast('最长排队等待必须在 30–7200 秒之间', 'err'); return;
        }
        el.disabled = true;
        try {
          if (isDemo()) {
            var dw = getDemoWaiting(st.siteID);
            dw.config = payload;
            dw.stats.enabled = payload.enabled;
            dw.stats.observe_only = payload.observe_only;
            dw.stats.max_active_sessions = payload.max_active_sessions;
            dw.stats.max_queue_size = payload.max_queue_size;
          } else {
            await apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/waiting-room', {
              method: 'PUT',
              body: payload
            });
          }
          UI.toast('等候室配置已保存并热加载', 'ok');
          await loadSite();
        } catch (e) {
          UI.toast('保存失败：' + e.message, 'err', 4200);
        } finally {
          el.disabled = false;
        }
      };

      act.drain = async function () {
        if (!st.siteID) return;
        var queued = (st.stats && st.stats.queued_count) || 0;
        var ok = await UI.confirmDialog({
          title: '确认一键清空排队队列？',
          desc: '站点：' + st.siteID + '（当前排队 ' + queued + ' 人）',
          warnTitle: '高风险操作：立即放行全部排队访客',
          bullets: [
            '当前排队中的所有访客将被立即放行至后端上游，可能带来瞬时流量洪峰。',
            '此操作会写入管理审计日志（POST /waiting-room/drain）。'
          ],
          okText: '确认清空并放行'
        });
        if (!ok) return;
        try {
          var drained = 0;
          if (isDemo()) {
            var dw = getDemoWaiting(st.siteID);
            drained = dw.stats.queued_count;
            dw.stats.active_count += drained;
            dw.stats.queued_count = 0;
            dw.stats.drained_total += drained;
          } else {
            var res = await apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/waiting-room/drain', {
              method: 'POST',
              body: { confirm: true }
            });
            drained = (res && res.drained) || 0;
          }
          UI.toast('已清空排队队列，立即放行 ' + drained + ' 名访客', 'ok');
          await loadSite();
        } catch (e) {
          UI.toast('清空排队失败：' + e.message, 'err', 4200);
        }
      };

      async function loadSite() {
        if (!st.siteID) { draw(); return; }
        try {
          var res = await fetchWR(st.siteID);
          st.cfg = (res && res.config) || {};
          st.stats = (res && res.stats) || {};
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      async function load() {
        stopPoll();
        host.innerHTML = head() + UI.skeletonKpi(6) + UI.card('等候室策略配置', '', UI.skeletonTable(5));
        try {
          st.sites = await loadSites();
          if (!st.siteID || !st.sites.some(function (s) { return s.id === st.siteID; })) {
            st.siteID = st.sites.length ? st.sites[0].id : '';
          }
          await loadSite();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      await load();
    }
  };

  /* ==========================================================================
     2. 高级频率限制 / 单 URL CC（17C.3 + 17B.14）  #/limit
     ========================================================================== */
  P.limit = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.scope = st.scope || 'site'; // site | global
      st.ipFilter = st.ipFilter || '';

      function apiPrefix() {
        if (st.scope === 'global') return '/api/v1/rate-limit';
        return '/api/v1/sites/' + encodeURIComponent(st.siteID) + '/rate-limit';
      }

      function head() {
        return hd('高级频率限制与单 URL CC',
          '滑动窗口 + 令牌桶、IPv6 /64 聚合、多级阶梯升级与一键解封 · 接口 /api/v1/.../rate-limit',
          '<div class="hstack" style="gap:8px;flex-wrap:wrap">' +
            UI.seg('rl-scope', [
              { k: 'site', label: '站点规则' },
              { k: 'global', label: '全局规则' }
            ], st.scope, 'setScope') +
            (st.scope === 'site' ? siteSelectHtml(st.sites, st.siteID, 'rl-site') : '') +
            '<button class="btn sm" data-act="reload">' + UI.icon('refresh') + ' 刷新</button>' +
          '</div>');
      }

      function summarizeSteps(r) {
        if (Array.isArray(r.staircase) && r.staircase.length > 0) {
          return r.staircase.map(function (s, idx) {
            return 'L' + (idx + 1) + ': ' + s.window_sec + 's/' + s.threshold + '次→' + s.action;
          }).join('；');
        }
        return (r.window_sec || 60) + 's / ' + (r.threshold || 0) + ' 次 → ' + (r.action || '-');
      }

      function pathSummary(r) {
        if (!r.path_pattern) return '<span class="muted">全路径</span>';
        return '<span class="tag mute">' + E(r.path_match || 'prefix') + '</span> <code class="mono">' + E(r.path_pattern) + '</code>';
      }

      function draw() {
        if (st.scope === 'site' && (!st.sites || !st.sites.length)) {
          host.innerHTML = head() + pageNote() + UI.empty('暂无可配置站点', '请先创建站点，或切换到「全局规则」配置全局频率限制。',
            '<button class="btn primary" data-act="setScope" data-value="global">切换到全局规则</button>');
          return;
        }
        var c = st.cfg || { enabled: false, ipv6_prefix_len: 64, max_ban_entries: 10000, max_ban_ttl_sec: 86400, rules: [] };
        var rules = Array.isArray(c.rules) ? c.rules : [];
        var logs = Array.isArray(st.logs) ? st.logs : [];
        var activeBans = logs.filter(function (l) { return l.status === 'active'; }).length;

        var kpis = '<div class="grid kpi">' +
          UI.kpi('防护状态', c.enabled ? '已启用' : '未启用', c.observe_only ? '当前为仅观察模式' : '按规则严格执行', 'shield') +
          UI.kpi('规则总数', UI.comma(rules.length), '已启用 ' + rules.filter(function (r) { return r.enabled; }).length + ' 条', 'filter') +
          UI.kpi('IPv6 聚合前缀', '/' + (c.ipv6_prefix_len || 64), '同网段共享计数桶', 'globe') +
          UI.kpi('生效中惩罚/封禁', UI.comma(activeBans), '封禁表上限 ' + UI.comma(c.max_ban_entries || 10000), 'alert') +
        '</div>';

        var settingsBody =
          '<div class="form">' +
            '<div class="form-grid-2">' +
              swRow('rl-enabled', '启用高级频率限制', !!c.enabled, '单请求只计数一次，多规则命中取最严动作') +
              swRow('rl-observe', '全局/站点仅观察模式', !!c.observe_only, '命中仅记录日志不阻断，适合新规则灰度') +
            '</div>' +
            '<div class="form-grid-3">' +
              fld('rl-ipv6', 'IPv6 聚合前缀长度', '<input class="input" id="rl-ipv6" type="number" min="32" max="128" value="' + E(c.ipv6_prefix_len || 64) + '">', '默认 /64（范围 32–128）') +
              fld('rl-max-ban', '封禁表硬上限', '<input class="input" id="rl-max-ban" type="number" min="0" max="1000000" value="' + E(c.max_ban_entries || 10000) + '">', '触顶告警不静默驱逐') +
              fld('rl-max-ttl', '封禁时长上限（秒）', '<input class="input" id="rl-max-ttl" type="number" min="0" max="86400" value="' + E(c.max_ban_ttl_sec || 86400) + '">', '管理员安全封顶（≤86400s）') +
            '</div>' +
            '<div class="hstack" style="justify-content:flex-end;gap:8px">' +
              '<button class="btn primary" data-act="saveBase">' + UI.icon('check') + ' 保存基础参数</button>' +
            '</div>' +
          '</div>';

        var rulesTable = rules.length ? UI.table([
          { label: '规则名称', render: function (r) { return '<div class="strong">' + E(r.name) + '</div>' + (r.observe_only ? '<span class="tag info">仅观察</span>' : ''); } },
          { label: '路径范围（单 URL CC）', render: pathSummary },
          { label: '维度', render: function (r) { return '<code class="mono">' + E(r.dimension || 'ip') + '</code>'; } },
          { label: '阈值 / 阶梯策略', render: function (r) { return '<span class="mono" style="font-size:12px">' + E(summarizeSteps(r)) + '</span>'; } },
          { label: '主动作', render: function (r) { return actionTag((r.staircase && r.staircase.length) ? r.staircase[r.staircase.length - 1].action : r.action); } },
          { label: '状态', render: function (r) { return r.enabled ? '<span class="tag ok">启用</span>' : '<span class="tag mute">停用</span>'; } },
          { label: '操作', cls: 'actions', render: function (r, i) {
            return '<button class="btn sm" data-act="toggleRule" data-idx="' + i + '">' + (r.enabled ? '停用' : '启用') + '</button> ' +
              '<button class="btn sm" data-act="editRule" data-idx="' + i + '">编辑</button> ' +
              '<button class="btn sm danger" data-act="delRule" data-idx="' + i + '">删除</button>';
          } }
        ], rules, { label: '频率限制规则' }) : UI.empty('暂无频率限制规则', '点击右上角「新增规则」创建单 URL CC、多维度或阶梯限频规则。');

        var logsToolbar = '<div class="toolbar">' +
          '<input class="input mono" id="rl-log-ip" placeholder="按 IP 过滤（如 203.0.113.42）" value="' + E(st.ipFilter) + '">' +
          '<button class="btn sm" data-act="filterLogs">查询日志</button>' +
          '<span class="grow"></span>' +
          '<input class="input mono" id="rl-unban-ip" placeholder="输入要解封的 IP">' +
          '<button class="btn sm" data-act="unbanInput">解封指定 IP</button>' +
          '<button class="btn sm danger" data-act="unbanAll">' + UI.icon('undo') + ' 一键解封全部</button>' +
        '</div>';

        var logsTable = logs.length ? UI.table([
          { label: '规则', render: function (l) { return '<div class="strong">' + E(l.rule_name) + '</div><div class="sub">' + E(l.detail) + '</div>'; } },
          { label: '客户端 IP / 网段', render: function (l) { return '<code class="mono">' + E(l.ip) + '</code>'; } },
          { label: '路径', render: function (l) { return '<code class="mono">' + E(l.path || '*') + '</code>'; } },
          { label: '动作', render: function (l) { return actionTag(l.action); } },
          { label: '命中', num: true, render: function (l) { return UI.comma(l.hits || 0); } },
          { label: '过期时间', render: function (l) { return '<span class="mono" style="font-size:11.5px">' + E(fmtTime(l.expires_at)) + '</span>'; } },
          { label: '状态', render: function (l) { return statusTag(l.status); } },
          { label: '操作', cls: 'actions', render: function (l) {
            if (l.status !== 'active') return '<span class="muted">-</span>';
            return '<button class="btn sm" data-act="unbanRow" data-ip="' + E(l.ip) + '">一键解封</button>';
          } }
        ], logs, { label: '限频命中日志' }) : UI.empty('暂无命中或封禁记录', '当请求触发频率限制或单 URL CC 时，会在此展示并支持一键解封。');

        host.innerHTML = head() + pageNote() + kpis +
          UI.card('基础限频参数', st.scope === 'global' ? '全局生效' : '站点 ID：' + st.siteID, settingsBody) +
          UI.cardFlush('频率限制与单 URL CC 规则', '支持 exact/prefix/regex 路径与多级阶梯升级', rulesTable,
            '<button class="btn sm primary" data-act="addRule">' + UI.icon('plus') + ' 新增规则</button>') +
          UI.cardFlush('命中日志与一键解封', '实时查看触发记录并解除误封', logsToolbar + logsTable);

        var sel = host.querySelector('#rl-site');
        if (sel) {
          sel.addEventListener('change', function () {
            st.siteID = sel.value;
            loadData();
          });
        }
      }

      async function persistConfig(nextCfg) {
        if (isDemo()) {
          if (st.scope === 'global') DEMO_STATE.rateLimitGlobal = nextCfg;
          else DEMO_STATE.rateLimitSites[st.siteID] = nextCfg;
          st.cfg = JSON.parse(JSON.stringify(nextCfg));
          return;
        }
        await apiV1(apiPrefix(), { method: 'PUT', body: nextCfg });
        st.cfg = nextCfg;
      }

      function openRuleModal(ruleIdx) {
        var isNew = ruleIdx < 0;
        var base = isNew ? {
          name: '',
          enabled: true,
          path_match: 'prefix',
          path_pattern: '',
          dimension: 'ip+path',
          window_sec: 60,
          threshold: 30,
          action: 'challenge',
          action_ttl_sec: 300,
          staircase: [],
          exempt_ips: [],
          observe_only: false
        } : JSON.parse(JSON.stringify(st.cfg.rules[ruleIdx]));

        var steps = Array.isArray(base.staircase) ? base.staircase.slice() : [];

        function renderStepsHTML() {
          if (!steps.length) {
            return '<div class="muted" style="font-size:12px;padding:6px 0">未配置阶梯时按上方单级阈值执行；可添加多级阶梯（如 L1 人机验证 → L2 临时封禁）。</div>';
          }
          return steps.map(function (s, idx) {
            return '<div class="step-row" data-step-idx="' + idx + '">' +
              '<span class="tag info">L' + (idx + 1) + '</span>' +
              '<input class="input" data-sf="window_sec" type="number" min="1" max="86400" value="' + E(s.window_sec || 60) + '" title="窗口(秒)">' +
              '<input class="input" data-sf="threshold" type="number" min="1" max="10000000" value="' + E(s.threshold || 10) + '" title="阈值(次)">' +
              '<select class="select" data-sf="action">' +
                ['challenge', 'block', 'ban', 'throttle', 'observe'].map(function (a) {
                  return '<option value="' + a + '"' + (s.action === a ? ' selected' : '') + '>' + a + '</option>';
                }).join('') +
              '</select>' +
              '<input class="input" data-sf="action_ttl_sec" type="number" min="1" max="86400" value="' + E(s.action_ttl_sec || 300) + '" title="处罚时长(秒)">' +
              '<button class="btn sm danger" type="button" data-act="rmStep" data-idx="' + idx + '">删</button>' +
            '</div>';
          }).join('');
        }

        function readStepsFromModal(modal) {
          var rows = modal.querySelectorAll('.step-row');
          var out = [];
          for (var i = 0; i < rows.length; i++) {
            var r = rows[i];
            out.push({
              window_sec: parseInt(r.querySelector('[data-sf="window_sec"]').value, 10) || 60,
              threshold: parseInt(r.querySelector('[data-sf="threshold"]').value, 10) || 1,
              action: r.querySelector('[data-sf="action"]').value || 'challenge',
              action_ttl_sec: parseInt(r.querySelector('[data-sf="action_ttl_sec"]').value, 10) || 300
            });
          }
          return out;
        }

        var body = '<div class="form">' +
          '<div class="form-grid-2">' +
            fld('rm-name', '规则名称', '<input class="input" id="rm-name" value="' + E(base.name) + '" placeholder="如：登录接口防爆破">', '必填') +
            fld('rm-dim', '计数维度', '<select class="select" id="rm-dim">' +
              ['ip', 'session', 'ip+path', 'session+path', 'path', 'global'].map(function (dm) {
                return '<option value="' + dm + '"' + (base.dimension === dm ? ' selected' : '') + '>' + dm + '</option>';
              }).join('') + '</select>', 'ip/ip+path 自动按 IPv6 前缀聚合') +
            fld('rm-pmatch', '路径匹配方式', '<select class="select" id="rm-pmatch">' +
              ['prefix', 'exact', 'regex'].map(function (pm) {
                return '<option value="' + pm + '"' + ((base.path_match || 'prefix') === pm ? ' selected' : '') + '>' + pm + '</option>';
              }).join('') + '</select>', '留空路径模式则对所有路径生效') +
            fld('rm-ppat', '路径模式（单 URL CC）', '<input class="input mono" id="rm-ppat" value="' + E(base.path_pattern || '') + '" placeholder="/api/login">', '留空表示全站路径') +
          '</div>' +
          '<div class="form-grid-2">' +
            fld('rm-win', '时间窗口（秒）', '<input class="input" id="rm-win" type="number" min="1" max="86400" value="' + E(base.window_sec || 60) + '">', '1–86400s') +
            fld('rm-thr', '触发阈值（次）', '<input class="input" id="rm-thr" type="number" min="1" max="10000000" value="' + E(base.threshold || 30) + '">', '窗口内超过该次数触发') +
            fld('rm-act', '触发动作', '<select class="select" id="rm-act">' +
              ['challenge', 'block', 'ban', 'throttle', 'observe'].map(function (a) {
                return '<option value="' + a + '"' + ((base.action || 'challenge') === a ? ' selected' : '') + '>' + a + '</option>';
              }).join('') + '</select>', 'throttle 走令牌桶限速') +
            fld('rm-ttl', '动作持续时长（秒）', '<input class="input" id="rm-ttl" type="number" min="1" max="86400" value="' + E(base.action_ttl_sec || 300) + '">', '1–86400s') +
          '</div>' +
          '<div class="field">' +
            '<div class="hstack" style="justify-content:space-between"><label>多级阶梯升级（可选：窗口 / 阈值 / 动作 / 时长）</label>' +
              '<button class="btn sm" type="button" data-act="addStep">' + UI.icon('plus') + ' 添加阶梯</button></div>' +
            '<div id="rm-steps">' + renderStepsHTML() + '</div>' +
          '</div>' +
          fld('rm-exempt', '规则豁免 IP / CIDR（每行一条）', '<textarea class="textarea mono" id="rm-exempt">' + E(joinLines(base.exempt_ips)) + '</textarea>', '') +
          '<div class="form-grid-2">' +
            swRow('rm-enabled', '启用此规则', !!base.enabled, '') +
            swRow('rm-observe', '仅观察（不拦截）', !!base.observe_only, '') +
          '</div>' +
        '</div>';

        UI.openModal({
          title: isNew ? '新增频率限制 / 单 URL CC 规则' : '编辑规则：' + base.name,
          size: 'wide',
          body: body,
          footer: '<div class="left"><button class="btn" data-close="1">取消</button></div>' +
            '<button class="btn primary" data-act="saveRule">保存规则</button>',
          onAct: async function (name, el, ctl) {
            var m = ctl.modal;
            if (name === 'addStep') {
              steps = readStepsFromModal(m);
              steps.push({ window_sec: 60, threshold: (steps.length + 1) * 20, action: steps.length ? 'ban' : 'challenge', action_ttl_sec: 300 });
              m.querySelector('#rm-steps').innerHTML = renderStepsHTML();
              return;
            }
            if (name === 'rmStep') {
              steps = readStepsFromModal(m);
              var idx = parseInt(el.getAttribute('data-idx'), 10);
              if (!isNaN(idx)) steps.splice(idx, 1);
              m.querySelector('#rm-steps').innerHTML = renderStepsHTML();
              return;
            }
            if (name !== 'saveRule') return;
            var rName = String(m.querySelector('#rm-name').value || '').trim();
            if (!rName) { UI.toast('请填写规则名称', 'err'); return; }
            var finalSteps = readStepsFromModal(m);
            var rule = {
              id: base.id || ('rl-' + Date.now()),
              name: rName,
              enabled: !!m.querySelector('#rm-enabled').checked,
              path_match: m.querySelector('#rm-pmatch').value,
              path_pattern: String(m.querySelector('#rm-ppat').value || '').trim(),
              dimension: m.querySelector('#rm-dim').value,
              window_sec: parseInt(m.querySelector('#rm-win').value, 10) || 60,
              threshold: parseInt(m.querySelector('#rm-thr').value, 10) || 1,
              action: m.querySelector('#rm-act').value,
              action_ttl_sec: parseInt(m.querySelector('#rm-ttl').value, 10) || 300,
              staircase: finalSteps,
              exempt_ips: splitLines(m.querySelector('#rm-exempt').value),
              observe_only: !!m.querySelector('#rm-observe').checked
            };
            var nextCfg = JSON.parse(JSON.stringify(st.cfg || { enabled: true, rules: [] }));
            nextCfg.rules = nextCfg.rules || [];
            if (isNew) nextCfg.rules.push(rule);
            else nextCfg.rules[ruleIdx] = rule;
            el.disabled = true;
            try {
              await persistConfig(nextCfg);
              ctl.close();
              UI.toast('规则已保存并热加载', 'ok');
              draw();
            } catch (e) {
              UI.toast('保存失败：' + e.message, 'err', 4200);
            } finally {
              el.disabled = false;
            }
          }
        });
      }

      act.setScope = function (el) {
        st.scope = el.getAttribute('data-value') || 'site';
        loadData();
      };
      act.reload = function () { load(); };

      act.saveBase = async function (el) {
        var nextCfg = JSON.parse(JSON.stringify(st.cfg || { rules: [] }));
        nextCfg.enabled = boolVal(host, 'rl-enabled');
        nextCfg.observe_only = boolVal(host, 'rl-observe');
        nextCfg.ipv6_prefix_len = intVal(host, 'rl-ipv6', 64);
        nextCfg.max_ban_entries = intVal(host, 'rl-max-ban', 10000);
        nextCfg.max_ban_ttl_sec = intVal(host, 'rl-max-ttl', 86400);
        el.disabled = true;
        try {
          await persistConfig(nextCfg);
          UI.toast('频率限制基础参数已保存', 'ok');
          draw();
        } catch (e) {
          UI.toast('保存失败：' + e.message, 'err', 4200);
        } finally {
          el.disabled = false;
        }
      };

      act.addRule = function () { openRuleModal(-1); };
      act.editRule = function (el) {
        var idx = parseInt(el.getAttribute('data-idx'), 10);
        if (!isNaN(idx)) openRuleModal(idx);
      };
      act.toggleRule = async function (el) {
        var idx = parseInt(el.getAttribute('data-idx'), 10);
        if (isNaN(idx) || !st.cfg || !st.cfg.rules || !st.cfg.rules[idx]) return;
        var nextCfg = JSON.parse(JSON.stringify(st.cfg));
        nextCfg.rules[idx].enabled = !nextCfg.rules[idx].enabled;
        try {
          await persistConfig(nextCfg);
          UI.toast(nextCfg.rules[idx].enabled ? '规则已启用' : '规则已停用', 'ok');
          draw();
        } catch (e) { UI.toast('更新失败：' + e.message, 'err'); }
      };
      act.delRule = async function (el) {
        var idx = parseInt(el.getAttribute('data-idx'), 10);
        if (isNaN(idx) || !st.cfg || !st.cfg.rules || !st.cfg.rules[idx]) return;
        var ruleName = st.cfg.rules[idx].name;
        var ok = await UI.confirmDialog({
          title: '删除频率限制规则',
          desc: '规则：' + ruleName,
          warnTitle: '删除后立即生效',
          bullets: ['删除后该规则将不再拦截或计数新请求。'],
          okText: '确认删除'
        });
        if (!ok) return;
        var nextCfg = JSON.parse(JSON.stringify(st.cfg));
        nextCfg.rules.splice(idx, 1);
        try {
          await persistConfig(nextCfg);
          UI.toast('规则已删除', 'ok');
          draw();
        } catch (e) { UI.toast('删除失败：' + e.message, 'err'); }
      };

      act.filterLogs = function () {
        st.ipFilter = strVal(host, 'rl-log-ip');
        loadData();
      };

      async function doUnbanIP(ip) {
        ip = String(ip || '').trim();
        if (!ip) { UI.toast('请输入要解封的 IP', 'err'); return; }
        try {
          var removed = 0;
          if (isDemo()) {
            DEMO_STATE.rateLogs.forEach(function (l) {
              if (l.ip === ip && l.status === 'active') { l.status = 'unbanned'; removed++; }
            });
          } else {
            var res = await apiV1(apiPrefix() + '/unban', { method: 'POST', body: { ip: ip } });
            removed = (res && res.unbanned) || 0;
          }
          UI.toast('已解封 ' + ip + '（解除 ' + removed + ' 条惩罚）', 'ok');
          await loadData();
        } catch (e) { UI.toast('解封失败：' + e.message, 'err', 4200); }
      }

      act.unbanInput = function () { doUnbanIP(strVal(host, 'rl-unban-ip')); };
      act.unbanRow = function (el) { doUnbanIP(el.getAttribute('data-ip')); };

      act.unbanAll = async function () {
        var ok = await UI.confirmDialog({
          title: '确认一键解封全部限频封禁？',
          desc: st.scope === 'global' ? '作用域：全局频率限制器' : '站点：' + st.siteID,
          warnTitle: '高风险操作：清空当前作用域全部限频惩罚',
          bullets: [
            '所有当前被频率限制封禁或人机验证的 IP 将立即恢复访问。',
            '此操作会记录管理审计日志（POST .../rate-limit/unban）。'
          ],
          requireText: 'UNBAN ALL',
          okText: '确认全部解封'
        });
        if (!ok) return;
        try {
          var removed = 0;
          if (isDemo()) {
            DEMO_STATE.rateLogs.forEach(function (l) {
              if (l.status === 'active') { l.status = 'unbanned'; removed++; }
            });
          } else {
            var res = await apiV1(apiPrefix() + '/unban', { method: 'POST', body: { all: true, confirm: true } });
            removed = (res && res.unbanned) || 0;
          }
          UI.toast('已清空全部限频惩罚，共解封 ' + removed + ' 条', 'ok');
          await loadData();
        } catch (e) { UI.toast('全量解封失败：' + e.message, 'err', 4200); }
      };

      async function loadData() {
        if (st.scope === 'site' && !st.siteID) { draw(); return; }
        try {
          if (isDemo()) {
            st.cfg = JSON.parse(JSON.stringify(st.scope === 'global' ? DEMO_STATE.rateLimitGlobal : getDemoRateLimitSite(st.siteID)));
            st.logs = DEMO_STATE.rateLogs.filter(function (l) {
              return !st.ipFilter || l.ip.indexOf(st.ipFilter) >= 0;
            });
          } else {
            var q = st.ipFilter ? ('?ip=' + encodeURIComponent(st.ipFilter) + '&limit=100') : '?limit=100';
            var r = await Promise.all([
              apiV1(apiPrefix()),
              apiV1(apiPrefix() + '/logs' + q)
            ]);
            st.cfg = (r[0] && r[0].config) || r[0] || {};
            st.logs = (r[1] && r[1].logs) || [];
          }
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      async function load() {
        host.innerHTML = head() + UI.skeletonKpi(4) + UI.card('加载中', '', UI.skeletonTable(5));
        try {
          st.sites = await loadSites();
          if (!st.siteID || !st.sites.some(function (s) { return s.id === st.siteID; })) {
            st.siteID = st.sites.length ? st.sites[0].id : '';
          }
          await loadData();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      await load();
    }
  };

  /* ==========================================================================
     3. 请求防重放（17C.4）  #/replay
     ========================================================================== */
  P.replay = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;

      function head() {
        return hd('请求防重放（Anti-Replay）',
          '一次性 Nonce 哈希校验与双击宽限窗防重复提交 · 接口 /api/v1/sites/{id}/replay-protection',
          '<div class="hstack" style="gap:8px;flex-wrap:wrap">' +
            siteSelectHtml(st.sites, st.siteID, 'rp-site') +
            '<button class="btn sm" data-act="reload">' + UI.icon('refresh') + ' 刷新</button>' +
          '</div>');
      }

      function draw() {
        if (!st.sites || !st.sites.length) {
          host.innerHTML = head() + pageNote() + UI.empty('暂无可配置站点', '请先在「防护应用」中创建至少一个站点，再为其启用请求防重放。',
            '<a class="btn primary" href="#/sites">前往防护应用</a>');
          return;
        }
        var c = st.cfg || {};
        var s = st.stats || {};
        var methods = Array.isArray(c.methods) && c.methods.length ? c.methods : ['POST', 'PUT', 'PATCH', 'DELETE'];

        var kpis = '<div class="grid kpi">' +
          UI.kpi('活跃 Nonce 哈希数', UI.comma(s.active_nonces || 0), '仅存 SHA-256，不落明文', 'key') +
          UI.kpi('累计签发', UI.comma(s.issued_total || 0), '自动跳过缓存与静态资源', 'check') +
          UI.kpi('正常核销', UI.comma(s.valid_total || 0), '双击宽限放行 ' + UI.comma(s.grace_total || 0), 'shield') +
          UI.kpi('重放 / 异常拦截', UI.comma(s.replay_total || 0), '缺失 Nonce ' + UI.comma(s.missing_total || 0) + ' · 容量淘汰 ' + UI.comma(s.evicted_total || 0), 'alert') +
        '</div>';

        var methodChecks = ['POST', 'PUT', 'PATCH', 'DELETE'].map(function (m) {
          var on = methods.indexOf(m) >= 0;
          return '<label class="chip' + (on ? ' on' : '') + '"><input type="checkbox" class="rp-method" value="' + m + '"' +
            (on ? ' checked' : '') + ' style="margin-right:4px">' + m + '</label>';
        }).join(' ');

        var formBody =
          '<div class="banner info" style="margin-bottom:14px">' + UI.icon('lock') +
            '<div><b>零明文与缓存兼容保障（17C.4）</b><div class="muted">' +
            '服务端仅以 SHA-256 哈希保存一次性 Nonce；对携带 <code>Cache-Control: public/max-age</code> 的响应及常见静态资源自动跳过注入，避免污染 CDN/浏览器缓存。' +
            '</div></div></div>' +
          '<div class="form">' +
            swRow('rp-enabled', '启用请求防重放保护', !!c.enabled, '对受保护方法校验 X-FBI-Nonce 请求头或 _fbi_nonce 表单字段') +
            '<div class="field"><label>受保护 HTTP 方法</label><div class="hstack" style="gap:8px;flex-wrap:wrap">' + methodChecks + '</div></div>' +
            '<div class="form-grid-3">' +
              fld('rp-ttl', 'Nonce 有效期（秒）', '<input class="input" id="rp-ttl" type="number" min="10" max="86400" value="' + E(c.nonce_ttl_sec || 300) + '">', '默认 300s，范围 10–86400s') +
              fld('rp-grace', '双击宽限窗（毫秒）', '<input class="input" id="rp-grace" type="number" min="0" max="30000" value="' + E(c.grace_window_ms !== undefined ? c.grace_window_ms : 2000) + '">', '允许窗口内首次重复点击，0 为严格单次') +
              fld('rp-max-store', '最大存储条数上限', '<input class="input" id="rp-max-store" type="number" min="0" max="1000000" value="' + E(c.max_store_entries || 100000) + '">', '满额按最旧淘汰，避免内存膨胀') +
            '</div>' +
            '<div class="form-grid-2">' +
              fld('rp-compat', '缺失 Nonce 兼容模式（compat_mode）', '<select class="select" id="rp-compat">' +
                [
                  { k: 'observe', l: 'observe（记录告警并放行，推荐灰度）' },
                  { k: 'challenge', l: 'challenge（触发人机验证）' },
                  { k: 'allow', l: 'allow（静默放行旧客户端）' }
                ].map(function (o) {
                  return '<option value="' + o.k + '"' + ((c.compat_mode || 'observe') === o.k ? ' selected' : '') + '>' + E(o.l) + '</option>';
                }).join('') + '</select>', '控制未携带 Nonce 的老客户端或第三方回调处置方式') +
              fld('rp-inject', 'Nonce 下发/注入方式（inject_mode）', '<select class="select" id="rp-inject">' +
                [
                  { k: 'auto', l: 'auto（响应头 + 表单隐藏域 + 轻量 fetch 脚本）' },
                  { k: 'form_only', l: 'form_only（响应头 + HTML 表单隐藏域）' },
                  { k: 'header_only', l: 'header_only（仅下发 X-FBI-Nonce 响应头）' }
                ].map(function (o) {
                  return '<option value="' + o.k + '"' + ((c.inject_mode || 'auto') === o.k ? ' selected' : '') + '>' + E(o.l) + '</option>';
                }).join('') + '</select>', '纯 API 站点建议选 header_only') +
            '</div>' +
            '<div class="form-grid-2">' +
              fld('rp-scope', '生效路径（每行一条）', '<textarea class="textarea mono" id="rp-scope" placeholder="留空表示全站写接口生效">' + E(joinLines(c.scope_paths)) + '</textarea>', '示例：/api/order*') +
              fld('rp-exempt', '豁免路径（每行一条）', '<textarea class="textarea mono" id="rp-exempt" placeholder="/api/webhook/*">' + E(joinLines(c.exempt_paths)) + '</textarea>', '第三方 Webhook 回调建议加入豁免') +
            '</div>' +
            '<div class="hstack" style="justify-content:flex-end;gap:8px;margin-top:6px">' +
              '<button class="btn" data-act="reload">重置未保存修改</button>' +
              '<button class="btn primary" data-act="save">' + UI.icon('check') + ' 保存并热加载</button>' +
            '</div>' +
          '</div>';

        host.innerHTML = head() + pageNote() + kpis +
          UI.card('请求防重放配置', '站点 ID：' + st.siteID, formBody);

        var sel = host.querySelector('#rp-site');
        if (sel) {
          sel.addEventListener('change', function () {
            st.siteID = sel.value;
            loadSite();
          });
        }
      }

      act.reload = function () { load(); };

      act.save = async function (el) {
        if (!st.siteID) return;
        var checkedMethods = [];
        var cbs = host.querySelectorAll('.rp-method');
        for (var i = 0; i < cbs.length; i++) {
          if (cbs[i].checked) checkedMethods.push(cbs[i].value);
        }
        if (!checkedMethods.length) {
          UI.toast('请至少选择一个受保护 HTTP 方法', 'err'); return;
        }
        var payload = {
          enabled: boolVal(host, 'rp-enabled'),
          methods: checkedMethods,
          nonce_ttl_sec: intVal(host, 'rp-ttl', 300),
          grace_window_ms: intVal(host, 'rp-grace', 2000),
          compat_mode: strVal(host, 'rp-compat') || 'observe',
          inject_mode: strVal(host, 'rp-inject') || 'auto',
          max_store_entries: intVal(host, 'rp-max-store', 100000),
          scope_paths: splitLines(strVal(host, 'rp-scope')),
          exempt_paths: splitLines(strVal(host, 'rp-exempt'))
        };
        if (payload.nonce_ttl_sec < 10 || payload.nonce_ttl_sec > 86400) {
          UI.toast('Nonce 有效期必须在 10–86400 秒之间', 'err'); return;
        }
        if (payload.grace_window_ms < 0 || payload.grace_window_ms > 30000) {
          UI.toast('双击宽限窗必须在 0–30000 毫秒之间', 'err'); return;
        }
        el.disabled = true;
        try {
          if (isDemo()) {
            var dr = getDemoReplay(st.siteID);
            dr.config = payload;
            dr.stats.enabled = payload.enabled;
          } else {
            await apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/replay-protection', {
              method: 'PUT',
              body: payload
            });
          }
          UI.toast('请求防重放配置已保存并热加载', 'ok');
          await loadSite();
        } catch (e) {
          UI.toast('保存失败：' + e.message, 'err', 4200);
        } finally {
          el.disabled = false;
        }
      };

      async function loadSite() {
        if (!st.siteID) { draw(); return; }
        try {
          if (isDemo()) {
            var dr = JSON.parse(JSON.stringify(getDemoReplay(st.siteID)));
            st.cfg = dr.config;
            st.stats = dr.stats;
          } else {
            var r = await Promise.all([
              apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/replay-protection'),
              apiV1('/api/v1/sites/' + encodeURIComponent(st.siteID) + '/replay-protection/stats')
            ]);
            st.cfg = (r[0] && r[0].config) || r[0] || {};
            st.stats = r[1] || (r[0] && r[0].stats) || {};
          }
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      async function load() {
        host.innerHTML = head() + UI.skeletonKpi(4) + UI.card('请求防重放配置', '', UI.skeletonTable(5));
        try {
          st.sites = await loadSites();
          if (!st.siteID || !st.sites.some(function (s) { return s.id === st.siteID; })) {
            st.siteID = st.sites.length ? st.sites[0].id : '';
          }
          await loadSite();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      await load();
    }
  };
})(window, document);
