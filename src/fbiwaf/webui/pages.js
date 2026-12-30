/* ============================================================================
   FBI-WAF 控制台 · 页面层（可运行静态原型 v0.3）
   ---------------------------------------------------------------------------
   本文件只做两件事：
     1) 定义侧栏导航 NAV（27 项雷池菜单 + 1 项自建「规则订阅」）
     2) 定义每个路由的 mount(host, ctx)：把 UI 组件拼成页面，并声明自己的动作
   数据来源：window.App.data(key) —— 默认「真实空态」，切到「演示数据」才读
             data.js 的样本，界面会显示红色「演示数据」标记。
   接口依据：docs/API-CONTRACT.md v1.0（本文件只读契约，不改契约）
   ========================================================================== */
(function (w) {
  'use strict';

  var UI = w.UI;
  var E = UI.esc;
  var P = {};          // 路由 -> 页面定义
  var NAV = [];        // 侧栏
  var NAVMAP = {};     // 路由 -> 导航项（取标题、状态）
  var TODO_META = {};  // 未实现菜单的边界说明

  function App() { return w.App; }
  function D(key) { return App().data(key); }
  function fnum(v) { return v === null || v === undefined ? '-' : UI.comma(v); }

  /* ---------- 通用小件 ---------- */
  function hd(title, sub, right) {
    return '<div class="page-hd"><div><h1>' + E(title) + '</h1>' +
      (sub ? '<p>' + E(sub) + '</p>' : '') + '</div>' +
      '<span class="spacer"></span>' + (right || '') + '</div>';
  }

  function fld(id, label, ctl, hint) {
    return '<div class="field"><label for="' + id + '">' + E(label) + '</label>' + ctl +
      (hint ? '<span class="hint">' + E(hint) + '</span>' : '') +
      '<span class="err" id="' + id + '-err"></span></div>';
  }

  function sw2(id, key, on) {
    return '<label class="sw"><input type="checkbox" data-act="toggle" data-id="' + id +
      '" data-sw="' + key + '"' + (on ? ' checked' : '') + '>' +
      '<span class="track"></span></label>';
  }

  function kv(pairs) {
    return '<dl class="kv">' + pairs.map(function (p) {
      return '<dt>' + E(p[0]) + '</dt><dd>' + (p[2] ? p[1] : E(String(p[1] === null || p[1] === undefined ? '-' : p[1]))) + '</dd>';
    }).join('') + '</dl>';
  }

  function pageNote() { return App().banner(); }

  /* ==========================================================================
     网络出口（#27 口径一 · A 方案）：全树唯一的 fetch 调用点
     - 同源部署默认打本站前缀；跨域部署由部署方设 window.FBIWAF_API_BASE
     - 返回解析后的 JSON；非 2xx 直接抛错，调用方不得把失败画成成功
     ========================================================================== */
  var API_BASE = '';
  function apiUrl(p) { return (w.FBIWAF_API_BASE || API_BASE) + p; }

  function api(path, opts) {
    opts = opts || {};
    var init = { method: opts.method || 'GET', credentials: 'same-origin', headers: {} };
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
      init.method = opts.method || 'POST';
    }
    return w.fetch(apiUrl(path), init).then(function (res) {
      var reader = res.text ? res.text() : Promise.resolve('');
      return reader.then(function (raw) {
        var data = null;
        if (raw) { try { data = JSON.parse(raw); } catch (e) { data = null; } }
        if (!res.ok) {
          var msg = (data && (data.error || data.message)) || ('HTTP ' + res.status);
          var err = new Error(msg);
          err.status = res.status;
          throw err;
        }
        return data;
      });
    });
  }

  w.WebUI = w.WebUI || {};
  w.WebUI.api = api;

  /* ==========================================================================
     侧栏导航：逐条对应 docs/WebUI-功能对照表.md 的 27 行
     ========================================================================== */
  NAV = [
    { g: '总览', items: [
      { k: 'dash', t: '监控大屏', icon: 'chart' },
      { k: 'statistics', t: '统计报表', icon: 'speed', todo: true },
      { k: 'traffic', t: '流量分析', icon: 'globe', todo: true },
      { k: 'posture', t: '安全态势', icon: 'eye', todo: true },
      { k: 'report', t: '防护报告', icon: 'download', todo: true }
    ] },
    { g: '防护', items: [
      { k: 'sites', t: '防护应用', icon: 'apps' },
      { k: 'detail', t: '应用详情', icon: 'list', todo: true },
      { k: 'httpflood', t: 'CC 防护', icon: 'bolt', todo: true },
      { k: 'limit', t: '频率限制', icon: 'speed', todo: true },
      { k: 'waiting', t: '等候室', icon: 'clock', todo: true },
      { k: 'captcha', t: '人机验证', icon: 'robot', todo: true },
      { k: 'authn', t: '身份认证', icon: 'key', todo: true },
      { k: 'approve', t: '审批记录', icon: 'check', todo: true },
      { k: 'blocks', t: '拦截页面', icon: 'x', todo: true },
      { k: 'defense', t: '攻击防护', icon: 'shield' },
      { k: 'inner', t: '加强规则', icon: 'book', todo: true },
      { k: 'semantics', t: '语义分析', icon: 'bolt', todo: true },
      { k: 'custom', t: '自定义规则', icon: 'edit', todo: true },
      { k: 'rules', t: '黑白名单', icon: 'filter' },
      { k: 'ipgroups', t: 'IP 组', icon: 'folders', todo: true }
    ] },
    { g: '日志与订阅', items: [
      { k: 'audit', t: '防护日志', icon: 'list' },
      { k: 'subscribe', t: '规则订阅', icon: 'refresh', badge: '自建' }
    ] },
    { g: '系统', items: [
      { k: 'cert', t: '证书管理', icon: 'lock', todo: true },
      { k: 'settings', t: '防护配置', icon: 'settings', todo: true },
      { k: 'system', t: '通用设置', icon: 'settings', todo: true },
      { k: 'info', t: '系统信息', icon: 'server', todo: true },
      { k: 'products', t: '更多工具', icon: 'ext', todo: true, skip: true },
      { k: 'general', t: '其它', icon: 'folders', todo: true, skip: true }
    ] }
  ];

  NAV.forEach(function (g) {
    g.items.forEach(function (it) { NAVMAP[it.k] = it; });
  });

  /* 未实现菜单的边界说明：依赖接口 + 关闭条件（写入对照表，也在占位页展示） */
  TODO_META = {
    statistics: { api: 'GET /api/overview、GET /api/audit/stats、GET /api/events', close: '四组报表（流量 / 攻击 / 拦截 / 来源）可切换，并支持按天导出 CSV' },
    traffic: { api: 'GET /api/overview、GET /api/events', close: '可按站点与时段下钻，含 QPS 曲线、状态码分布、慢请求 Top' },
    posture: { api: 'GET /api/overview、GET /api/acl、GET /api/cc', close: '风险评分卡 + 未加固项清单，每项可点击跳转到对应配置页' },
    report: { api: 'GET /api/audit/export（当前仅 jsonl/csv）、PDF 导出契约未定义（见对照表 §四-1）', close: '按日 / 周生成防护报告并导出，含攻击趋势与 Top 攻击源', owner: '青岚（契约）+ 墨渊（排期）' },
    detail: { api: 'GET /api/sites/{id}、GET /api/events?site=', close: '站点详情含证书状态、上游健康、规则命中 Top 与近 24h 曲线' },
    httpflood: { api: 'GET/PUT /api/cc、GET /api/cc/bans、POST /api/cc/ban|unban', close: 'CC 规则增删改、封禁列表与手工解封，附命中曲线' },
    limit: { api: 'GET/PUT /api/cc', close: '频率限制规则编辑、预览与灰度生效' },
    waiting: { api: 'GET/PUT /api/cc（waiting_room 段）', close: '等待室开关、容量、放行速率与自定义排队页' },
    captcha: { api: 'GET/PUT /api/captcha（契约未定义，见对照表 §四-2）', close: '人机验证策略配置与通过率统计', owner: '青岚（契约）+ 墨渊（排期）' },
    authn: { api: 'GET/PUT /api/authn（契约未定义，见对照表 §四-3）、GET /api/overview', close: '站点身份认证、SSO 与登录日志', owner: '青岚（契约）+ 墨渊（排期）' },
    approve: { api: '契约未定义（依赖审批流后端，见对照表 §四-4）', close: '变更审批单据列表、审批通过与回滚记录', owner: '青岚（契约）+ 墨渊（排期）' },
    blocks: { api: 'GET/PUT /api/pages（契约未定义，见对照表 §四-5）', close: '拦截页模板编辑、变量预览与按站点绑定', owner: '青岚（契约）+ 墨渊（排期）' },
    inner: { api: 'GET /api/rules/items?file=inner、POST /api/rules/items/{id}/disable|enable', close: '加强规则条目可检索、可逐条开关，并显示规则原文' },
    semantics: { api: 'GET/PUT /api/defense（rules.paranoia、rules.audit_only）', close: '语义分析独立页：命中样本、误报回灌与等级说明' },
    custom: { api: '契约未定义（自定义规则 DSL，见对照表 §四-6）', close: '自定义规则编辑、语法校验（POST /api/rules/validate）与发布', owner: '青岚（契约）+ 墨渊（排期）' },
    rules: { api: 'GET /api/rules/items、POST /api/rules/enable|disable', close: '规则条目检索 + 逐条启停（现行实现，见 #27）' },
    ipgroups: { api: 'GET /api/system（ip_groups 段）', close: 'IP 组增删改 + 被哪些规则引用（删除前做引用检查）' },
    cert: { api: '契约未定义（证书上传与续签，见对照表 §四-7）', close: '证书上传、到期提醒、自动续签与一键替换', owner: '青岚（契约）+ 墨渊（排期）' },
    settings: { api: 'GET/PUT /api/config（契约未定义，文档 §11 已标注，见对照表 §四-8）', close: '通用配置分组保存、修改前后差异对比与生效确认', owner: '青岚（契约）+ 墨渊（排期）' },
    system: { api: 'GET /api/system、POST /api/password', close: '系统设置、账号管理、API Token 与登录安全策略' },
    info: { api: 'GET /api/system、GET /api/overview', close: '版本、构建时间、授权状态、运行指标与自检入口' },
    products: { api: '无（雷池为第三方工具外链聚合）', close: '不引入外部工具入口，避免控制台出现无法维护的死链' },
    general: { api: '无（雷池为杂项开关容器：埋点、beta 标记等）', close: '相关开关已并入「通用设置」，不再单列菜单' }
  };

  /* ==========================================================================
     1. 监控大屏  GET /api/overview + GET /api/events
     ========================================================================== */
  P.dash = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.range = st.range || '24h';

      function head() {
        return hd('监控大屏', '实时 QPS、拦截量与攻击类型分布 · 接口 GET /api/overview + GET /api/events',
          UI.seg('range', [
            { k: '1h', label: '近 1 小时' },
            { k: '24h', label: '近 24 小时' },
            { k: '7d', label: '近 7 天' }
          ], st.range, 'range'));
      }

      act.range = function (el) { st.range = el.getAttribute('data-value'); load(); };
      act.reload = function () { load(); };

      async function load() {
        host.innerHTML = head() + UI.skeletonKpi(6) +
          UI.card('请求与拦截趋势', '近 24 小时', UI.skeletonTable(4)) +
          UI.card('攻击类型分布', '按规则族聚合', UI.skeletonTable(3));
        try {
          var r = await Promise.all([D('stats'), D('sites'), D('audit'), D('meta')]);
          st.stats = r[0] || {};
          st.sites = r[1] || [];
          st.audit = r[2] || [];
          st.meta = r[3] || {};
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      function draw() {
        var t = st.stats.traffic || {}, k = t.kpi || {}, th = st.stats.threat || {};
        var hasTrend = Array.isArray(t.qps) && t.qps.length > 0;
        var kpis = '<div class="grid kpi">' + [
          UI.kpi('总请求', fnum(k.req), '峰值 QPS ' + E(t.peakQps || '-'), 'chart'),
          UI.kpi('拦截请求', fnum(k.block), '拦截率 ' + (k.block === null || k.req === null || k.block === undefined ? '-' : UI.pct(k.block, k.req)), 'shield'),
          UI.kpi('受攻击 IP', fnum(k.attackIp), '独立访客 ' + fnum(k.uv), 'attack'),
          UI.kpi('防护站点', String(st.sites.length), st.sites.length ? '全部托管在本机' : '尚未添加站点', 'apps'),
          UI.kpi('异常响应', (k.e4xx === null && k.e5xx === null) ? '-' : fnum((k.e4xx || 0) + (k.e5xx || 0)),
            '4xx ' + fnum(k.e4xx) + ' · 5xx ' + fnum(k.e5xx), 'alert'),
          UI.kpi('规则版本', E(st.meta.version || '-'), '构建 ' + E(st.meta.build || '-'), 'book')
        ].join('') + '</div>';

        var trend = hasTrend
          ? UI.lineChart([
              { name: '请求', data: t.qps },
              { name: '拦截', data: t.block, color: '#c0392b' }
            ], { labels: t.hours, h: 168 })
          : UI.empty({
              icon: 'chart', title: '暂无流量数据',
              desc: 'GET /api/overview 未返回 traffic 序列。接入后端后由本卡渲染；也可把左下角数据源切换为「演示数据」查看图表形态。'
            });

        var types = Array.isArray(th.types) ? th.types : [];
        var donutHtml = types.length
          ? UI.donut(types, 168)
          : UI.empty({ icon: 'attack', title: '暂无攻击记录', desc: '攻击类型分布由 GET /api/events 聚合，当前没有命中记录。' });

        var regions = Array.isArray(t.regions) ? t.regions : [];
        var geoHtml = regions.length
          ? UI.geoList(regions)
          : UI.empty({
              icon: 'globe', title: '暂无来源地域数据',
              desc: '契约缺口 D-02：GET /api/overview 未定义 geo_distribution 字段，v1.1 补字段后由本卡渲染。'
            });

        var recent = st.audit.slice(0, 8);
        var recentHtml = recent.length ? UI.table([
          { label: '时间', k: 'time', w: '92px' },
          { label: '站点', k: 'siteName' },
          { label: '来源 IP', k: 'ip', cls: 'mono' },
          { label: 'URI', render: function (r) { return '<span class="truncate">' + E(r.uri) + '</span>'; } },
          { label: '命中规则', k: 'rule' },
          { label: '动作', render: function (r) { return UI.tag(r.action, r.action === '拦截' ? 'err' : 'warn'); } }
        ], recent, { label: '监控大屏' }) : UI.empty({ icon: 'book', title: '暂无防护事件', desc: 'GET /api/events 返回空列表。' });

        host.innerHTML = head() + pageNote() + kpis +
          UI.card('请求与拦截趋势', 'QPS 与拦截量 · 近 24 小时', trend) +
          '<div class="grid c2">' +
            UI.card('攻击类型分布', '按规则族聚合', donutHtml) +
            UI.card('来源地域分布', 'Top 10', geoHtml) +
          '</div>' +
          UI.cardFlush('最新防护事件', '最近 8 条命中', recentHtml,
            '<a class="btn sm" href="#/audit">全部日志</a>');
      }

      await load();
    }
  };

  /* ==========================================================================
     2. 站点管理  GET/POST /api/sites
     ========================================================================== */
  var SW_LABEL = { cc: 'CC 防护', bot: '人机验证', auth: '身份认证' };

  P.sites = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.q = st.q || '';
      st.sites = [];

      function head() {
        return hd('站点管理', '域名、上游与防护开关 · 接口 GET /api/sites',
          '<button class="btn primary" data-act="create">' + UI.icon('plus') + '新增站点</button>');
      }

      function toolbar() {
        return '<div class="toolbar"><div class="search">' + UI.icon('search', 'ico') +
          '<input class="input" id="sq" placeholder="搜索域名 / 名称 / 上游" value="' + E(st.q) + '"></div>' +
          '<button class="btn" data-act="search">查询</button>' +
          '<span class="spacer"></span>' +
          '<span class="muted">共 ' + st.sites.length + ' 个站点 · GET /api/sites</span></div>';
      }

      function matched() {
        var q = st.q.toLowerCase();
        return st.sites.filter(function (s) {
          if (!q) return true;
          return (s.host + ' ' + s.name + ' ' + s.upstream).toLowerCase().indexOf(q) >= 0;
        });
      }

      function draw() {
        var list = matched();
        var body = list.length ? UI.table([
          { label: '站点', render: function (s) { return '<div class="strong">' + E(s.name) + '</div><div class="sub mono">' + E(s.host) + '</div>'; } },
          { label: '上游', render: function (s) { return '<span class="mono truncate">' + E(s.upstream) + '</span>'; } },
          { label: '模式', w: '84px', render: function (s) { return UI.tag(s.mode, s.mode === '防护' ? 'ok' : 'warn'); } },
          { label: '今日请求', num: true, w: '96px', render: function (s) { return fnum(s.todayReq); } },
          { label: '今日拦截', num: true, w: '96px', render: function (s) { return fnum(s.todayBlock); } },
          { label: 'CC 防护', w: '76px', render: function (s) { return sw2(s.id, 'cc', s.cc); } },
          { label: '人机验证', w: '78px', render: function (s) { return sw2(s.id, 'bot', s.bot); } },
          { label: '身份认证', w: '78px', render: function (s) { return sw2(s.id, 'auth', s.auth); } },
          { label: '操作', w: '130px', cls: 'actions', render: function (s) {
              return '<button class="btn sm" data-act="edit" data-id="' + s.id + '">编辑</button> ' +
                     '<button class="btn sm danger" data-act="del" data-id="' + s.id + '">删除</button>';
            } }
        ], list, { label: '防护应用' }) : UI.empty({
          icon: 'apps',
          title: st.q ? '没有匹配的站点' : '还没有防护站点',
          desc: st.q ? '换个关键词，或清空搜索条件。' : '添加站点后，该域名的流量才会经过本机 WAF；未接入的域名直连上游。',
          actions: st.q
            ? [{ label: '清空搜索', act: 'clear' }]
            : [{ label: '新增站点', act: 'create', primary: true }]
        });

        host.innerHTML = head() + pageNote() + toolbar() +
          UI.cardFlush('站点列表', list.length + ' 个已接入', body);
      }

      async function load() {
        host.innerHTML = head() + UI.skeletonTable(6);
        try {
          st.sites = (await D('sites')) || [];
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      act.reload = function () { load(); };
      act.clear = function () { st.q = ''; draw(); };
      act.search = function () {
        var el = host.querySelector('#sq');
        st.q = el ? el.value.trim() : '';
        draw();
      };
      act.create = function () { form(null); };
      act.edit = function (el) {
        var id = +el.getAttribute('data-id');
        var s = st.sites.filter(function (x) { return x.id === id; })[0];
        form(s || null);
      };
      act.del = function (el) { remove(+el.getAttribute('data-id')); };
      act.toggle = function (el) {
        var id = +el.getAttribute('data-id'), key = el.getAttribute('data-sw');
        var s = st.sites.filter(function (x) { return x.id === id; })[0];
        if (!s) return;
        s[key] = !!el.checked;
        UI.toast('已' + (s[key] ? '开启' : '关闭') + '「' + SW_LABEL[key] + '」：' + s.host, s[key] ? 'ok' : 'warn');
      };

      function form(site) {
        var isNew = !site;
        var v = site || { name: '', host: '', upstream: '', mode: '防护' };
        var m = UI.openModal({
          title: isNew ? '新增站点' : '编辑站点',
          desc: isNew ? '域名需已解析到本机；上游是业务真实服务地址。保存即 POST /api/sites。' : v.host,
          body: '<div class="form-grid">' +
            fld('f-name', '站点名称', '<input class="input" id="f-name" value="' + E(v.name) + '" placeholder="如：官网">', '用于识别的别名') +
            fld('f-host', '域名', '<input class="input" id="f-host" value="' + E(v.host) + '" placeholder="www.example.com">', '不带协议与路径') +
            fld('f-up', '上游地址', '<input class="input" id="f-up" value="' + E(v.upstream) + '" placeholder="http://127.0.0.1:8080">', '支持 http:// 与 https://') +
            fld('f-mode', '防护模式', '<select class="select" id="f-mode">' +
              '<option' + (v.mode === '防护' ? ' selected' : '') + '>防护</option>' +
              '<option' + (v.mode === '仅观察' ? ' selected' : '') + '>仅观察</option></select>', '仅观察只记录不拦截') +
            '</div>',
          footer: '<div class="left"><button class="btn" data-close="1">取消</button></div>' +
            '<button class="btn primary" data-act="save">' + (isNew ? '创建站点' : '保存修改') + '</button>',
          onAct: function (a, el, api) { if (a === 'save') save(api); }
        });

        function save(api) {
          var name = (m.el.querySelector('#f-name').value || '').trim();
          var hostv = (m.el.querySelector('#f-host').value || '').trim();
          var up = (m.el.querySelector('#f-up').value || '').trim();
          var mode = m.el.querySelector('#f-mode').value;
          var errs = [];

          ['f-name', 'f-host', 'f-up'].forEach(function (id) {
            var n = m.el.querySelector('#' + id + '-err');
            if (n) n.textContent = '';
          });

          if (!name) errs.push(['f-name', '请填写站点名称']);
          if (!/^[a-z0-9][a-z0-9.-]*$/i.test(hostv)) errs.push(['f-host', '域名格式不正确（不要带协议与路径）']);
          else if (st.sites.some(function (s) { return s.host === hostv && s.host !== v.host; })) errs.push(['f-host', '该域名已被其它站点占用']);
          if (!/^https?:\/\/.+/.test(up)) errs.push(['f-up', '上游需以 http:// 或 https:// 开头']);

          if (errs.length) {
            errs.forEach(function (p) {
              var n = m.el.querySelector('#' + p[0] + '-err');
              if (n) n.textContent = p[1];
            });
            UI.toast(errs[0][1], 'err');
            return;
          }

          if (isNew) {
            var nid = st.sites.reduce(function (a, s) { return Math.max(a, s.id); }, 0) + 1;
            st.sites.unshift({
              id: nid, name: name, host: hostv, upstream: up, upstreamRaw: up, mode: mode,
              todayReq: 0, todayBlock: 0, cc: true, bot: false, auth: false, attack: 0,
              cert: '-', tls: 'TLS 1.2/1.3', created: new Date().toISOString().slice(0, 10),
              route: '/', tamper: false
            });
            UI.toast('已创建站点 ' + hostv, 'ok');
          } else {
            v.name = name; v.host = hostv; v.upstream = up; v.mode = mode;
            UI.toast('已保存 ' + hostv, 'ok');
          }
          api.close();
          draw();
        }
      }

      async function remove(id) {
        var s = st.sites.filter(function (x) { return x.id === id; })[0];
        if (!s) return;
        var ok = await UI.confirmDialog({
          title: '删除站点',
          desc: '将 ' + s.host + ' 从防护列表移除，删除后需重新添加才能恢复防护。',
          warnTitle: '此操作不可撤销',
          bullets: [
            '该域名流量将不再经过本机 WAF，直连上游',
            '已有防护日志保留，不会随站点删除',
            '站点证书与规则绑定一并失效'
          ],
          requireText: s.host,
          okText: '删除站点',
          cancelText: '取消',
          danger: true
        });
        if (!ok) { UI.toast('已取消，站点未删除', 'warn'); return; }
        st.sites = st.sites.filter(function (x) { return x.id !== id; });
        UI.toast('已删除站点 ' + s.host, 'ok');
        draw();
      }

      await load();
    }
  };

  /* ==========================================================================
     3. 攻击防护（防护策略）  GET/PUT /api/defense
     ========================================================================== */
  var MODE_LABEL = { block: '拦截模式', observe: '仅观察', audit: '审计模式', off: '防护已关闭' };

  P.defense = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.d = null;
      st.dirty = false;

      function head() {
        return hd('攻击防护', '引擎模式、检测模块与阈值 · 接口 GET/PUT /api/defense');
      }

      async function load() {
        host.innerHTML = head() + UI.skeletonTable(6) + UI.card('语义分析', '引擎阈值', UI.skeletonTable(3));
        try {
          st.d = await D('defense');
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      function disabled() {
        return App().mode === 'demo' ? '' : ' disabled';
      }

      function draw() {
        var d = st.d;
        if (!d || !Array.isArray(d.modules) || !d.modules.length) {
          host.innerHTML = head() + pageNote() + UI.card('攻击防护', '', UI.empty({
            icon: 'shield', title: '暂无防护配置',
            desc: 'GET /api/defense 没有返回配置对象。接入后端后本页显示模块开关与阈值；也可把数据源切成「演示数据」查看形态。',
            actions: [{ label: '重试', act: 'reload', primary: true }]
          }));
          return;
        }

        var r = d.rules || {};
        var modeHtml = UI.seg('mode', [
          { k: 'block', label: '拦截模式' },
          { k: 'observe', label: '仅观察' },
          { k: 'audit', label: '审计模式' }
        ], d.mode, 'mode');

        var modeCard = UI.card('引擎模式', '当前：' + (MODE_LABEL[d.mode] || d.mode || '-'),
          '<div class="hstack">' + modeHtml + '<span class="muted">拦截模式命中即阻断；仅观察只记录；审计模式额外记录请求体片段。</span></div>' +
          (d.mode === 'off' ? '<div class="banner err" style="margin-top:10px">' + UI.icon('alert') +
            '<div><b>防护已全部关闭</b><div class="muted">当前为纯转发，所有请求直接回源。恢复请选择「拦截模式」并重新开启需要检测的模块。</div></div></div>' : ''),
          '<span class="tag ' + (d.mode === 'block' ? 'ok' : d.mode === 'off' ? 'err' : 'warn') + '">' +
            E(MODE_LABEL[d.mode] || '未知') + '</span>');

        var modRows = d.modules.map(function (m) {
          return '<tr><td><div class="strong">' + E(m.name) + '</div><div class="sub">' + E(m.desc || '') + '</div></td>' +
            '<td class="num"><input class="input" type="number" min="0" max="9" style="width:74px;text-align:right" ' +
              'data-act="thr" data-id="' + E(m.id) + '" value="' + E(String(m.threshold)) + '"' + disabled() + '></td>' +
            '<td style="width:74px">' + (function () {
              return '<label class="sw"><input type="checkbox" data-act="mod" data-id="' + E(m.id) + '"' +
                (m.on ? ' checked' : '') + disabled() + '><span class="track"></span></label>';
            })() + '</td></tr>';
        }).join('');

        var modCard = UI.cardFlush('攻击类型检测', '共 ' + d.modules.length + ' 个模块 · 阈值越低越敏感（0 最严）',
          '<div class="tbl-wrap" tabindex="0" role="region" aria-label="攻击防护数据表（可横向滚动）"><table class="tbl"><thead><tr><th scope="col">检测模块</th><th scope="col" class="num">阈值</th><th scope="col">启用</th></tr></thead>' +
          '<tbody>' + modRows + '</tbody></table></div>');

        var semCard = UI.card('语义分析引擎', 'GET/PUT /api/defense · rules',
          '<div class="hstack" style="gap:16px;flex-wrap:wrap">' +
            '<label class="sw"><input type="checkbox" data-act="semantic"' + (r.semantic ? ' checked' : '') + disabled() +
              '><span class="track"></span><span class="sw-label">启用语义分析</span></label>' +
            '<label class="sw"><input type="checkbox" data-act="auditOnly"' + (r.audit_only ? ' checked' : '') + disabled() +
              '><span class="track"></span><span class="sw-label">误报只审计（不拦截）</span></label>' +
          '</div>' +
          '<div class="sec-title" style="margin-top:14px">语义等级 paranoia</div>' +
          '<div class="hstack">' + UI.seg('paranoia', [
            { k: '1', label: '1 宽松' }, { k: '2', label: '2 标准' },
            { k: '3', label: '3 严格' }, { k: '4', label: '4 最严' }
          ], String(r.paranoia), 'paranoia') + '<span class="muted">等级越高越容易误报，建议从 2 起步观察一周。</span></div>');

        var engCard = UI.card('引擎阈值', '入站 / 出站检测强度与请求体上限',
          '<div class="form-grid">' +
            fld('e-in', '入站阈值 inbound_threshold',
              '<input class="input" id="e-in" type="number" min="0" max="9" value="' + E(String(r.inbound_threshold)) + '"' + disabled() + '>',
              '数字越小越敏感，默认 5') +
            fld('e-out', '出站阈值 outbound_threshold',
              '<input class="input" id="e-out" type="number" min="0" max="9" value="' + E(String(r.outbound_threshold)) + '"' + disabled() + '>',
              '响应体检测强度，默认 4') +
            fld('e-body', '请求体扫描上限 body_limit（字节）',
              '<input class="input" id="e-body" type="number" min="1024" step="1024" value="' + E(String(r.body_limit)) + '"' + disabled() + '>',
              '超过上限部分不参与检测') +
            '</div>');

        var dangerCard = UI.card('危险操作', '关闭后 WAF 只做转发',
          '<div class="banner warn">' + UI.icon('alert') +
            '<div><b>关闭全部防护</b><div class="muted">所有站点停止检测与拦截，等于把 WAF 从链路上摘掉。仅用于排障，处理完请立即恢复。</div></div>' +
            '<span class="spacer"></span><button class="btn danger" data-act="offAll"' + disabled() + '>关闭全部防护</button></div>');

        host.innerHTML = head() + pageNote() + modeCard + modCard +
          '<div class="grid c2">' + semCard + engCard + '</div>' + dangerCard;
      }

      act.reload = function () { load(); };
      act.mode = function (el) {
        if (!st.d) return;
        st.d.mode = el.getAttribute('data-value');
        draw();
        UI.toast('防护模式已切换为「' + (MODE_LABEL[st.d.mode] || st.d.mode) + '」', 'ok');
      };
      act.mod = function (el) {
        if (!st.d) return;
        var id = el.getAttribute('data-id');
        var m = st.d.modules.filter(function (x) { return x.id === id; })[0];
        if (!m) return;
        m.on = !!el.checked;
        UI.toast((m.on ? '已启用「' : '已关闭「') + m.name + '」检测', m.on ? 'ok' : 'warn');
      };
      act.thr = function (el) {
        if (!st.d) return;
        var id = el.getAttribute('data-id');
        var m = st.d.modules.filter(function (x) { return x.id === id; })[0];
        if (!m) return;
        var v = parseInt(el.value, 10);
        if (isNaN(v) || v < 0 || v > 9) { el.value = String(m.threshold); UI.toast('阈值需为 0-9 的整数', 'err'); return; }
        m.threshold = v;
        UI.toast('「' + m.name + '」阈值已设为 ' + v, 'ok');
      };
      act.semantic = function (el) {
        if (!st.d) return;
        st.d.rules.semantic = !!el.checked;
        UI.toast('语义分析已' + (el.checked ? '启用' : '停用'), el.checked ? 'ok' : 'warn');
      };
      act.auditOnly = function (el) {
        if (!st.d) return;
        st.d.rules.audit_only = !!el.checked;
        UI.toast(el.checked ? '语义命中只记录不拦截' : '语义命中恢复拦截', el.checked ? 'warn' : 'ok');
      };
      act.paranoia = function (el) {
        if (!st.d) return;
        st.d.rules.paranoia = parseInt(el.getAttribute('data-value'), 10);
        draw();
        UI.toast('语义等级已设为 ' + st.d.rules.paranoia, 'ok');
      };
      act.offAll = async function () {
        var ok = await UI.confirmDialog({
          title: '关闭全部防护',
          desc: '所有站点的检测与拦截会立即停止，WAF 变成纯转发。',
          warnTitle: '这是最高危的操作',
          bullets: [
            '攻击流量将直达上游业务',
            '已开启的检测模块全部置为关闭',
            '恢复需要逐项重新开启，不会自动还原'
          ],
          requireText: '关闭',
          okText: '仍要关闭',
          cancelText: '取消',
          danger: true
        });
        if (!ok) { UI.toast('已取消，防护状态未变', 'warn'); return; }
        st.d.mode = 'off';
        st.d.modules.forEach(function (m) { m.on = false; });
        draw();
        UI.toast('防护已全部关闭，请尽快恢复', 'err');
      };

      await load();
    }
  };

  /* ==========================================================================
     4. 防护日志  GET /api/events + /api/audit/export
     ========================================================================== */
  P.audit = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.page = 1; st.size = 12; st.q = ''; st.site = ''; st.action = '';
      st.rows = []; st.sites = [];

      function head() {
        return hd('防护日志', '命中事件检索与导出 · 接口 GET /api/events?n=200 + GET /api/audit/export',
          '<button class="btn" data-act="export">' + UI.icon('download') + '导出 CSV</button>');
      }

      function toolbar() {
        var siteOpts = ['<option value="">全部站点</option>'].concat(st.sites.map(function (s) {
          return '<option value="' + E(s.name) + '"' + (st.site === s.name ? ' selected' : '') + '>' + E(s.name) + '</option>';
        })).join('');
        var actOpts = ['<option value="">全部动作</option>', '<option value="拦截"', '<option value="观察"']
          .map(function (o, i) {
            if (i === 0) return o;
            var v = i === 1 ? '拦截' : '观察';
            return '<option value="' + v + '"' + (st.action === v ? ' selected' : '') + '>' + v + '</option>';
          }).join('');
        return '<div class="toolbar">' +
          '<div class="search">' + UI.icon('search', 'ico') +
            '<input class="input" id="aq" placeholder="搜索 IP / URI / 规则" value="' + E(st.q) + '"></div>' +
          '<select class="select" id="asite">' + siteOpts + '</select>' +
          '<select class="select" id="aaction">' + actOpts + '</select>' +
          '<button class="btn" data-act="query">查询</button>' +
          '<button class="btn ghost" data-act="reset">重置</button>' +
          '<span class="spacer"></span>' +
          '<span class="muted">命中 ' + filtered().length + ' 条 · 近 24 小时</span></div>';
      }

      function filtered() {
        var q = st.q.toLowerCase();
        return st.rows.filter(function (r) {
          if (st.site && r.siteName !== st.site) return false;
          if (st.action && r.action !== st.action) return false;
          if (!q) return true;
          return (String(r.ip) + ' ' + r.uri + ' ' + r.rule + ' ' + r.time).toLowerCase().indexOf(q) >= 0;
        });
      }

      function draw() {
        var list = filtered();
        var start = (st.page - 1) * st.size;
        var pageRows = list.slice(start, start + st.size);
        if (!pageRows.length && st.page > 1) { st.page = 1; pageRows = list.slice(0, st.size); }

        var body = list.length ? UI.table([
          { label: '时间', k: 'time', w: '92px' },
          { label: '站点', k: 'siteName' },
          { label: '来源 IP', k: 'ip', cls: 'mono', w: '132px' },
          { label: '地域', k: 'region', w: '92px' },
          { label: '方法', k: 'method', w: '68px' },
          { label: 'URI', render: function (r) { return '<span class="truncate">' + E(r.uri) + '</span>'; } },
          { label: '命中规则', k: 'rule' },
          { label: '动作', w: '76px', render: function (r) { return UI.tag(r.action, r.action === '拦截' ? 'err' : 'warn'); } },
          { label: '', w: '72px', cls: 'actions', render: function (r) {
              return '<button class="btn sm" data-act="detail" data-id="' + r.id + '">详情</button>';
            } }
        ], pageRows, { label: '防护日志' }) + UI.pager(st.page, st.size, list.length, 'page')
          : UI.empty({
              icon: 'book',
              title: st.q || st.site || st.action ? '没有匹配的防护事件' : '暂无防护事件',
              desc: st.q || st.site || st.action
                ? '当前筛选条件下无记录，点「重置」回到全部事件。'
                : 'GET /api/events 返回空列表。没有命中记录说明还没有攻击流量，或站点尚未接入。',
              actions: st.q || st.site || st.action
                ? [{ label: '重置筛选', act: 'reset' }]
                : [{ label: '刷新', act: 'reload', primary: true }]
            });

        host.innerHTML = head() + pageNote() + toolbar() +
          UI.cardFlush('事件列表', list.length + ' 条', body);
      }

      function detail(id) {
        var r = st.rows.filter(function (x) { return x.id === id; })[0];
        if (!r) return;
        UI.openModal({
          title: '事件详情 · ' + (r.rule || '未知规则'),
          desc: r.uri,
          size: 'wide',
          body: kv([
            ['事件 ID', r.id], ['时间', r.time], ['站点', r.siteName + '（' + r.site + '）'],
            ['来源 IP', r.ip], ['地域', r.region], ['方法', r.method],
            ['URI', r.uri], ['命中规则', r.rule], ['规则 ID', r.ruleId],
            ['处置动作', UI.tag(r.action, r.action === '拦截' ? 'err' : 'warn'), true]
          ]) +
          '<div class="sec-title" style="margin-top:16px">原始事件（GET /api/events 单条）</div>' +
          '<pre class="mono json">' + E(JSON.stringify(r, null, 2)) + '</pre>',
          footer: '<div class="left"><button class="btn" data-close="1">关闭</button></div>'
        });
      }

      function cell(v) {
        var s = v === null || v === undefined ? '' : String(v);
        return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
      }

      act.export = function () {
        var list = filtered();
        if (!list.length) { UI.toast('当前没有可导出的事件', 'warn'); return; }
        var head = ['时间', '站点', '来源IP', '地域', '方法', 'URI', '命中规则', '动作'].join(',');
        var body = list.map(function (r) {
          return [r.time, r.siteName, r.ip, r.region, r.method, r.uri, r.rule, r.action].map(cell).join(',');
        }).join('\r\n');
        var blob = new Blob(['\ufeff' + head + '\r\n' + body], { type: 'text/csv;charset=utf-8' });
        var url = URL.createObjectURL(blob);
        var a = document.createElement('a');
        a.href = url;
        a.download = 'fbiwaf-events-' + new Date().toISOString().slice(0, 10) + '.csv';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
        UI.toast('已导出 ' + list.length + ' 条事件（本地生成，等同 GET /api/audit/export?format=csv）', 'ok');
      };

      act.query = function () {
        var q = host.querySelector('#aq');
        var s = host.querySelector('#asite');
        var a = host.querySelector('#aaction');
        st.q = q ? q.value.trim() : '';
        st.site = s ? s.value : '';
        st.action = a ? a.value : '';
        st.page = 1;
        draw();
      };
      act.reset = function () {
        st.q = ''; st.site = ''; st.action = ''; st.page = 1;
        draw();
      };
      act.page = function (el) {
        var p = parseInt(el.getAttribute('data-page'), 10);
        if (!isNaN(p) && p > 0) { st.page = p; draw(); }
      };
      act.detail = function (el) { detail(+el.getAttribute('data-id')); };
      act.reload = function () { load(); };

      async function load() {
        host.innerHTML = head() + UI.skeletonTable(8);
        try {
          var r = await Promise.all([D('audit'), D('sites')]);
          st.rows = r[0] || [];
          st.sites = r[1] || [];
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      await load();
    }
  };

  /* ==========================================================================
     4b. 黑白名单  GET /api/rules/items + POST /api/rules/enable|disable
     四态：加载 / 错误 / 空 / 有数据。逐条启停走真实后端，失败不改本地状态。
     ========================================================================== */
  P.rules = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.rows = []; st.q = ''; st.phase = 'loading'; st.err = '';

      function doc() { return w.document; }

      function head() {
        return hd('黑白名单', '规则条目与逐条启停 · 接口 GET /api/rules/items（启停：POST /api/rules/enable|disable）',
          '<button class="btn" data-act="reload">' + UI.icon('refresh') + '刷新</button>');
      }

      function sevKind(s) {
        var v = String(s || '').toLowerCase();
        if (v === 'critical' || v === 'high' || v === 'error') return 'err';
        if (v === 'medium' || v === 'warn') return 'warn';
        if (v === 'low') return 'info';
        return 'mute';
      }

      function matched() {
        var q = String(st.q || '').trim().toLowerCase();
        if (!q) return st.rows;
        return st.rows.filter(function (x) {
          var hay = [x.id, x.msg, x.vars, x.file, x.tags].join(' ').toLowerCase();
          return hay.indexOf(q) >= 0;
        });
      }

      function toolbar() {
        return '<div class="hstack" style="padding:12px 16px;gap:8px">' +
          '<input class="input" id="rules-q" placeholder="按 id / 关键字过滤，回车搜索" value="' + E(st.q) + '" style="max-width:280px">' +
          '<button class="btn sm" data-act="search">搜索</button>' +
          '<button class="btn sm" data-act="clear">清空</button>' +
          '<span style="flex:1"></span>' +
          '<span class="sub">共 ' + st.rows.length + ' 条，停用 ' +
            st.rows.filter(function (x) { return x.disabled; }).length + ' 条</span>' +
        '</div>';
      }

      function listBody() {
        var rows = matched();
        if (!rows.length) {
          if (st.q) {
            return UI.empty({ icon: 'filter', title: '没有匹配「' + st.q + '」的规则',
              desc: '试试清空关键字，或去掉前缀再搜（支持 id / msg / vars / file / tags 子串）。',
              actions: [{ label: '清空条件', act: 'clear', primary: true }] });
          }
          return UI.empty({ icon: 'filter', title: '暂无规则条目',
            desc: 'GET /api/rules/items 返回空列表：规则文件可能尚未加载。检查 rules.files 配置后点「刷新」。',
            actions: [{ label: '重试', act: 'reload', primary: true }] });
        }
        return UI.table([
          { label: '规则 ID', cls: 'mono', render: function (x) {
              var id = String(x.id || '-');
              return '<span class="strong" title="' + E(id) + '">' + E(id.length > 28 ? id.slice(0, 26) + '…' : id) + '</span>'; } },
          { label: '级别', w: '92px', render: function (x) { return UI.tag(x.severity || '-', sevKind(x.severity)); } },
          { label: '说明', render: function (x) { return E(x.msg || '-'); } },
          { label: '位置', w: '168px', cls: 'mono sub', render: function (x) {
              return E(String(x.file || '-').replace(/^.*[\\/]/, '')) + (x.line ? ':' + x.line : ''); } },
          { label: '状态', w: '86px', render: function (x) {
              return UI.tag(x.disabled ? '已停用' : '生效中', x.disabled ? 'mute' : 'ok'); } },
          { label: '操作', w: '96px', cls: 'actions', render: function (x) {
              return '<button class="btn sm' + (x.disabled ? '' : ' danger') + '" data-act="toggle" data-id="' +
                E(String(x.id)) + '">' + (x.disabled ? '启用' : '停用') + '</button>'; } }
        ], rows, { label: '黑白名单' });
      }

      function draw() {
        if (st.phase === 'loading') { host.innerHTML = head() + pageNote() + UI.skeletonTable(6); return; }
        if (st.phase === 'error') { host.innerHTML = head() + pageNote() + UI.errorBox(st.err, 'reload'); return; }
        host.innerHTML = head() + pageNote() +
          UI.cardFlush('规则条目', st.rows.length + ' 条',
            toolbar() + listBody(),
            '<button class="btn sm" data-act="reload">' + UI.icon('refresh') + '刷新</button>');
      }

      async function load() {
        st.phase = 'loading'; draw();
        try {
          var rows = await w.WebUI.api('/api/rules/items?limit=200');
          st.rows = Array.isArray(rows) ? rows : [];
          st.phase = 'ready';
          draw();
        } catch (e) {
          st.phase = 'error'; st.err = e.message; draw();
        }
      }

      act.reload = function () { load(); };
      act.clear = function () { st.q = ''; draw(); };
      act.search = function () {
        var el = doc().getElementById('rules-q');
        st.q = el ? String(el.value || '') : '';
        draw();
      };
      act.toggle = async function (el) {
        var id = String(el.getAttribute('data-id') || '');
        var target = st.rows.filter(function (x) { return String(x.id) === id; })[0];
        if (!target) { UI.toast('未找到该规则，请刷新', 'err'); return; }
        var disable = !target.disabled;
        el.disabled = true;
        try {
          var r = await w.WebUI.api('/api/rules/' + (disable ? 'disable' : 'enable'),
            { method: 'POST', body: { id: id } });
          if (!r || (r.status !== 'disabled' && r.status !== 'enabled')) {
            throw new Error('后端返回缺少 status 字段');
          }
          target.disabled = r.status === 'disabled';
          UI.toast('已' + (target.disabled ? '停用' : '启用') + ' ' + id, 'ok');
          draw();
        } catch (e) {
          // 不做乐观更新：后端没确认就保持原状态，避免"界面成功、实际没生效"。
          UI.toast('操作失败：' + e.message + '（规则状态未改动）', 'err');
          el.disabled = false;
        }
      };

      await load();
    }
  };

  /* ==========================================================================
     5. 规则订阅  GET/PUT /api/subscribe + POST /api/subscribe/check|apply|rollback
     ========================================================================== */
  P.subscribe = {
    async mount(host, ctx) {
      var act = ctx.acts, st = ctx.state;
      st.feeds = [];

      function head() {
        return hd('规则订阅', '规则集版本、订阅源与回滚 · 接口 GET /api/subscribe',
          '<button class="btn" data-act="addSource">' + UI.icon('plus') + '新增订阅</button>' +
          '<button class="btn" data-act="reload">' + UI.icon('refresh') + '刷新</button>');
      }

      function prevOf(f) {
        var h = Array.isArray(f.history) ? f.history : [];
        var cur = f.version;
        for (var i = 0; i < h.length; i++) {
          var x = h[i];
          var v = typeof x === 'string' ? x : (x && (x.version || x.v)) || null;
          if (v && v !== cur) return v;
        }
        return null;
      }

      function feedOf(el) {
        var want = el.getAttribute('data-id');
        return function (x) { return String(x.id) === String(want); };
      }

      function versionCard() {
        var f = st.feeds[0];
        if (!f) {
          return UI.card('规则集状态', 'GET /api/subscribe', UI.empty({
            icon: 'refresh', title: '暂无订阅数据',
            desc: 'GET /api/subscribe 未返回订阅源。接入后端后本页显示规则集版本与回滚入口。',
            actions: [{ label: '重试', act: 'reload', primary: true }]
          }));
        }
        return UI.card('规则集状态', '当前安装版本',
          kv([
            ['规则集', f.name], ['版本号', f.version], ['更新时间', f.updated],
            ['规则条目', String(f.items) + ' 条'], ['签名', f.signed ? '已签名校验' : '未签名'],
            ['来源', f.url]
          ]) +
          '<div class="hstack" style="margin-top:12px">' +
            '<button class="btn" data-act="check" data-id="' + f.id + '">' + UI.icon('refresh') + '检查更新</button>' +
            '<button class="btn" data-act="apply" data-id="' + f.id + '">' + UI.icon('download') + '应用更新</button>' +
          '</div>',
          UI.tag(f.auto ? '自动更新已开' : '自动更新已关', f.auto ? 'ok' : 'mute'));
      }

      function draw() {
        var list = st.feeds;
        var body = list.length ? UI.table([
          { label: '订阅源', render: function (f) { return '<div class="strong">' + E(f.name) + '</div><div class="sub mono truncate">' + E(f.url) + '</div>'; } },
          { label: '类型', k: 'kind', w: '84px' },
          { label: '版本', k: 'version', cls: 'mono', w: '128px' },
          { label: '条目', num: true, w: '76px', render: function (f) { return fnum(f.items); } },
          { label: '更新时间', k: 'updated', w: '128px' },
          { label: '自动更新', w: '86px', render: function (f) {
              return '<label class="sw"><input type="checkbox" data-act="auto" data-id="' + f.id + '"' +
                (f.auto ? ' checked' : '') + '><span class="track"></span></label>';
            } },
          { label: '操作', w: '196px', cls: 'actions', render: function (f) {
              return '<button class="btn sm" data-act="check" data-id="' + f.id + '">检查更新</button> ' +
                     '<button class="btn sm danger" data-act="rollback" data-id="' + f.id + '">回滚</button>';
            } }
        ], list, { label: '规则订阅' }) : UI.empty({ icon: 'refresh', title: '暂无订阅源', desc: 'GET /api/subscribe 返回空列表。' });

        host.innerHTML = head() + pageNote() + versionCard() +
          UI.cardFlush('订阅源', list.length + ' 个', body) +
          UI.card('回滚说明', 'POST /api/subscribe/rollback',
            '<div class="banner warn">' + UI.icon('alert') +
            '<div><b>回滚会把线上规则退回到上一个已安装版本</b>' +
            '<div class="muted">回滚后立即生效，期间规则集存在空窗；建议在低峰执行，并确认上一版本没有已知误报问题。</div></div></div>');
      }

      act.reload = function () { load(); };
      act.check = function (el) {
        var f = st.feeds.filter(feedOf(el))[0];
        if (!f) { UI.toast('未找到对应订阅源，请刷新', 'err'); return; }
        UI.toast('静态原型：未连接后端，未真正发起 ' + (f.url || '订阅源') + ' 的检查（POST /api/subscribe/check）', 'warn');
      };
      act.apply = function (el) {
        var f = st.feeds.filter(feedOf(el))[0];
        if (!f) { UI.toast('未找到对应订阅源，请刷新', 'err'); return; }
        UI.toast('当前已是最新版本 ' + f.version + '（离线原型未联网）', 'warn');
      };
      act.auto = function (el) {
        var f = st.feeds.filter(feedOf(el))[0];
        if (!f) { UI.toast('未找到对应订阅源，请刷新', 'err'); return; }
        f.auto = !!el.checked;
        UI.toast(f.name + ' 自动更新已' + (f.auto ? '开启' : '关闭'), f.auto ? 'ok' : 'warn');
      };
      act.rollback = async function (el) {
        var f = st.feeds.filter(feedOf(el))[0];
        if (!f) { UI.toast('未找到对应订阅源，请刷新', 'err'); return; }
        var prev = prevOf(f);
        if (!prev) { UI.toast(f.name + ' 没有可回滚的历史版本', 'warn'); return; }
        var ok = await UI.confirmDialog({
          title: '回滚规则集',
          desc: f.name + '：' + f.version + ' → ' + prev,
          warnTitle: '回滚立即生效，无法撤销',
          bullets: [
            '回滚后规则集立即生效，正在拦截的请求会按旧版本判定',
            '回滚窗口期内新增的攻击特征不再被拦截',
            '如需重新升级，请再次执行「检查更新」'
          ],
          requireText: '回滚',
          okText: '确认回滚',
          cancelText: '取消',
          danger: true
        });
        if (!ok) { UI.toast('已取消，规则版本仍为 ' + f.version, 'warn'); return; }
        var old = f.version;
        f.version = prev;
        f.updated = '刚刚回滚';
        var rest = (f.history || []).filter(function (v) { return v !== old && v !== prev; });
        f.history = [prev, old].concat(rest);
        UI.toast('已回滚：' + old + ' → ' + prev, 'ok');
        draw();
      };

      /* 新增订阅：没有单源新增端点，按真实契约 GET 全量 → 追加 → PUT 整体保存 */
      async function saveSource(src, ctl) {
        try {
          var cfg = await w.WebUI.api('/api/subscribe');
          if (!cfg || !Array.isArray(cfg.sources)) {
            throw new Error('GET /api/subscribe 未返回 sources 数组');
          }
          var sources = cfg.sources.map(function (x) {
            return { name: x.name, url: x.url, enabled: !!x.enabled, interval_sec: x.interval_sec || 3600 };
          });
          sources.push({ name: src.name, url: src.url, enabled: true, interval_sec: src.interval_sec });
          await w.WebUI.api('/api/subscribe', {
            method: 'PUT',
            body: {
              enabled: !!cfg.enabled,
              channel: cfg.channel || 'stable',
              auto_apply: !!cfg.auto_apply,
              sources: sources
            }
          });
          if (ctl) ctl.close();
          UI.toast('已新增订阅 ' + src.name + '（共 ' + sources.length + ' 个源）', 'ok');
          await load();
        } catch (e) {
          // PUT 失败不插行、不改本地列表：把后端原文交给用户。
          UI.toast('新增失败：' + e.message + '（未写入，列表未改动）', 'err');
        }
      }

      act.addSource = function () {
        UI.openModal({
          title: '新增订阅源',
          desc: '保存即写入配置：GET /api/subscribe 取全量 → 追加 → PUT /api/subscribe',
          size: 'md',
          body: '<div class="form">' +
            fld('ns-name', '名称', '<input class="input" id="ns-name" placeholder="例如 community-rules" autocomplete="off">', '必填，用于在列表中区分来源') +
            fld('ns-url', '清单地址', '<input class="input mono" id="ns-url" placeholder="https://example.com/rules.json" autocomplete="off">', '必填，须 http(s):// 开头') +
            fld('ns-iv', '轮询间隔（秒）', '<input class="input" id="ns-iv" value="3600" inputmode="numeric">', '最小 60 秒，与后端 config 校验一致') +
            '</div>',
          footer: '<div class="left"><button class="btn" data-close="1">取消</button></div>' +
            '<button class="btn primary" data-act="saveSource">保存</button>',
          onAct: function (name, el, ctl) {
            if (name !== 'saveSource') return;
            var d = w.document;
            var nm = String((d.getElementById('ns-name') || {}).value || '').trim();
            var url = String((d.getElementById('ns-url') || {}).value || '').trim();
            var ivRaw = String((d.getElementById('ns-iv') || {}).value || '').trim();
            var iv = parseInt(ivRaw, 10);
            var bad = null;
            if (!nm) bad = '名称必填';
            else if (!/^https?:\/\/\S+$/i.test(url)) bad = '清单地址必须以 http(s):// 开头';
            else if (!ivRaw || isNaN(iv) || iv < 60) bad = '轮询间隔需 ≥ 60 秒';
            if (bad) { UI.toast(bad, 'err'); return; }
            el.disabled = true;
            el.textContent = '保存中…';
            saveSource({ name: nm, url: url, interval_sec: iv }, ctl).then(function () {
              el.disabled = false; el.textContent = '保存';
            });
          }
        });
      };

      async function load() {
        host.innerHTML = head() + UI.skeletonTable(5);
        try {
          st.feeds = (await D('feeds')) || [];
          draw();
        } catch (e) {
          host.innerHTML = head() + pageNote() + UI.errorBox(e.message, 'reload');
        }
      }

      await load();
    }
  };

  /* ==========================================================================
     6. 登录（雷池登录页的同构版）
     ========================================================================== */
  P.login = {
    async mount(host, ctx) {
      var act = ctx.acts;
      var meta = {};
      try { meta = (await D('meta')) || {}; } catch (e) { meta = {}; }
      var demo = App().mode === 'demo';

      host.innerHTML = '<div class="auth-wrap"><div class="auth-card">' +
        '<div class="brand"><span class="logo">' + UI.brandMark() + '</span>' +
          '<div><h1>FBI-WAF 控制台</h1><p class="sub">本机 Web 应用防火墙</p></div></div>' +
        (demo ? '<div class="banner warn" style="margin-bottom:12px">' + UI.icon('alert') +
          '<div><b>演示数据模式</b><div class="muted">界面数据为内置样本，不是真实流量。</div></div></div>' : '') +
        '<div class="form">' +
          fld('l-user', '账号', '<input class="input" id="l-user" value="admin" autocomplete="username">', '') +
          fld('l-pass', '密码', '<input class="input" id="l-pass" type="password" placeholder="请输入登录密码" autocomplete="current-password">', '') +
          '<button class="btn primary" data-act="login" style="height:36px;justify-content:center">登录</button>' +
          '<div class="row"><span>HTTP Basic 认证</span><span class="tag info">离线原型</span></div>' +
        '</div>' +
        '<div class="auth-foot">v' + E(meta.version || '-') + ' · 构建 ' + E(meta.build || '-') +
          '<br>静态原型：认证未接后端，点「登录」直接进入界面预览</div>' +
      '</div></div>';

      act.login = function () {
        var u = host.querySelector('#l-user');
        if (!u || !u.value.trim()) { UI.toast('请填写账号', 'err'); return; }
        UI.toast('离线原型：跳过 HTTP Basic 校验，进入控制台', 'warn');
        w.App.setAuthed(true);
        location.hash = '#/dash';
      };
    }
  };

  /* ==========================================================================
     7. 未实现菜单的占位页（每项给出责任人、依赖接口、关闭条件）
     ========================================================================== */
  P.todo = {
    async mount(host, ctx) {
      var key = ctx.route;
      var item = NAVMAP[key] || { t: key, todo: true };
      var meta = TODO_META[key] || {};
      var act = ctx.acts;
      var skip = !!item.skip;

      act.back = function () { location.hash = '#/dash'; };

      host.innerHTML = hd(
        item.t + (skip ? ' · 不采用' : ' · 待实现（v0.3）'),
        skip ? '该菜单在本项目中不提供，理由见下' : '当前版本只保留侧栏入口，功能在 v0.3 交付',
        '<button class="btn" data-act="back">返回监控大屏</button>'
      ) + pageNote() + UI.card(skip ? '为什么不提供' : '交付边界', '写入 docs/WebUI-功能对照表.md',
        kv([
          ['雷池菜单', item.t],
          ['本系统状态', skip ? '不采用' : '未实现（v0.3）'],
          ['依赖接口', meta.api || '待梳理'],
          ['责任人', meta.owner || '墨渊（排期）'],
          ['关闭条件', meta.close || '待补充'],
          ['当前可见面', skip ? '不提供入口功能，仅在本页说明理由' : '侧栏入口 + 本页边界说明']
        ]) +
        (skip ? '' : '<div class="banner info" style="margin-top:12px">' + UI.icon('clock') +
          '<div><b>为什么先做四页</b><div class="muted">v0.3 只交付能真实闭环的四页：监控大屏、站点管理、攻击防护、防护日志。' +
          '其余菜单先保留入口，避免出现「点了就空白」的死链。</div></div></div>')
      );
    }
  };

  /* ---------- 导出 ---------- */
  w.PAGES = P;
  w.NAV = NAV;
  w.NAVMAP = NAVMAP;
  w.TODO_META = TODO_META;
})(window);
