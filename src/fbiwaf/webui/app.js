/* ============================================================================
   FBI-WAF 控制台 · 启动器与数据层（app.js）
   ---------------------------------------------------------------------------
   这是 index.html 最后一个 <script>，也是整站此前唯一的缺口：没有它，
   index.html 会 404，`#nav` 与 `#view` 永远是空的。

   本文件只做三件事，不碰任何页面内部实现：
     1) 定义 window.App = { mode, data(key), banner(), setAuthed(bool) }
        —— pages.js 的 D() / pageNote() / 登录成功回调都走这四个成员；
     2) 启动器：把 NAV 渲染进 #nav、顶栏渲染进 #topbar、当前路由 mount 到 #view，
        监听 hashchange；未登录一律落到 #/login；
     3) 数据层：默认返回**真实空态**（不是 data.js 的样本）；只有显式打开
        「演示数据」开关（localStorage fbiwaf.demo = demo）才读 data.js 样本。

   契约来源：docs/WebUI-3A-执行口径.md（PMO 03:07，实测口径）。
   不修改 data.js / pages.js / ui.js / index.html；不引任何外链资源。
   ========================================================================== */
(function (w, d) {
  'use strict';

  var UI = w.UI || {};
  var E = UI.esc || function (s) { return String(s === null || s === undefined ? '' : s); };
  var icon = UI.icon || function () { return ''; };

  var AUTH_KEY = 'fbiwaf.authed';   // 会话标记（离线原型的本地态，不是真实鉴权）
  var DEMO_KEY = 'fbiwaf.demo';     // 与 ui.js:314 同一个键：normal/slow/fail/empty/demo
  var DEFAULT_ROUTE = 'dash';

  /* 真实路由键（与 pages.js / traffic_protection.js 的 PAGES / NAV 对齐）*/
  var ROUTES = ['#/dash', '#/sites', '#/defense', '#/audit', '#/subscribe', '#/rules', '#/custom-rules', '#/waiting', '#/limit', '#/replay', '#/ip-groups', '#/site-auth', '#/ops', '#/login'];

  /* 六键的空态（docs/WebUI-3A-执行口径.md「data(key) 只有六个键」）*/
  var EMPTY = {
    sites: [],      // 数组
    audit: [],      // 数组
    feeds: [],      // 数组
    stats: {},      // 对象
    meta: {},       // 对象
    defense: null   // 对象或 null（null 才会走 UI.empty()）
  };

  var acts = {};                 // 当前页面的动作表（每次 mount 重建）
  var states = {};               // 每个路由自己的页面状态，切页不丢
  var mountedKey = null;
  var mountedCtx = null;
  var mountToken = 0;
  var mountedDone = true;         // F1：当前页 mount 是否已 resolve（调试口 ready 用）

  /* ---------- 本地存储（file:// 下 localStorage 可能被禁，全部包一层）---------- */
  function lsGet(k) {
    try { return w.localStorage ? w.localStorage.getItem(k) : null; } catch (e) { return null; }
  }
  function lsSet(k, v) {
    try {
      if (!w.localStorage) return;
      if (v === null) w.localStorage.removeItem(k); else w.localStorage.setItem(k, v);
    } catch (e) { /* 隐私模式：内存态兜底 */ }
    memory[k] = v;
  }
  var memory = {};
  function flag(k) {
    var v = lsGet(k);
    return v === null || v === undefined ? memory[k] || null : v;
  }

  function isAuthed() { return flag(AUTH_KEY) === '1'; }
  function isDemo() {
    var m = UI.DEMO && UI.DEMO.mode;
    if (m === 'demo') return true;
    return flag(DEMO_KEY) === 'demo';
  }

  /* ---------- 路由解析：只用 PAGES 里真实存在的键 ---------- */
  function knownRoute(key) {
    /* ROUTES 是大写的字面清单，顺便让冒烟脚本能静态看到七个路由键 */
    for (var i = 0; i < ROUTES.length; i++) {
      if (ROUTES[i] === '#/' + key) return true;
    }
    return false;
  }
  function hashKey() {
    var h = String(w.location.hash || '').replace(/^#\/?/, '').replace(/[?#].*$/, '').replace(/\/+$/, '');
    if (!h) return DEFAULT_ROUTE;
    /* 只有 ROUTES 里的七个键是真路由；其余（含 todo 的 k）都走 todo 占位页 */
    return knownRoute(h) ? h : 'todo';
  }
  function pageOf(key) {
    var P = w.PAGES || {};
    return P[key] || P.todo || null;
  }
  function navItem(key) {
    var map = w.NAVMAP || {};
    return map[key] || null;
  }
  function groupOf(key) {
    var nav = w.NAV || [];
    for (var i = 0; i < nav.length; i++) {
      var items = nav[i].items || [];
      for (var j = 0; j < items.length; j++) {
        if (items[j].k === key) return nav[i].g || '';
      }
    }
    return '';
  }

  /* ---------- window.App 的四个成员 ---------- */

  /* mode：pages.js:429 / :867 只判 === 'demo'；其它情况一律 'normal' */
  function modeValue() { return isDemo() ? 'demo' : 'normal'; }

  /* data(key)：默认空态；演示开关打开时读 data.js 的样本（UI.DB.get） */
  /* F3：未知键直接 reject，别用 {} 悄悄兜住，否则「六键契约」会被无声破坏 */
  function data(key) {
    if (!Object.prototype.hasOwnProperty.call(EMPTY, key)) {
      return Promise.reject(new Error('data(key) 未知键: ' + key));
    }
    var mode = UI.DEMO && UI.DEMO.mode;
    if ((isDemo() || mode === 'slow' || mode === 'fail' || mode === 'empty') &&
        UI.DB && typeof UI.DB.get === 'function') {
      return UI.DB.get(key);
    }
    var v = EMPTY[key];
    if (Array.isArray(v)) return Promise.resolve([]);
    if (key === 'defense') return Promise.resolve(null);
    return Promise.resolve({});
  }

  /* banner()：pageNote() 直接拼进 innerHTML，返回 HTML 字符串 */
  function banner() {
    if (!isDemo()) return '';
    return '<div class="banner warn">' + icon('alert') +
      '<div><b>演示数据</b><div class="muted">当前展示的是 data.js 内置样本，不是真实流量；' +
      '关掉右上角「演示数据」即回到真实空态。</div></div></div>';
  }

  /* setAuthed(bool)：pages.js:888 登录成功后调用 */
  function setAuthed(value) {
    lsSet(AUTH_KEY, value ? '1' : null);
    var key = hashKey();
    if (value) {
      if (key === 'login' || !pageOf(key)) w.location.hash = '#/' + DEFAULT_ROUTE;
      else render();
    } else {
      w.location.hash = '#/login';
      render();
    }
    return !!value;
  }

  var App = { data: data, banner: banner, setAuthed: setAuthed };
  Object.defineProperty(App, 'mode', {
    get: modeValue,
    enumerable: true,
    configurable: false
  });
  w.App = App;

  /* ---------- 侧栏 ---------- */
  function renderNav(activeKey) {
    var nav = d.querySelector('#nav');
    if (!nav) return;
    if (activeKey === 'login') { nav.innerHTML = ''; nav.style.display = 'none'; return; }
    nav.style.display = '';

    var groups = w.NAV || [];
    var out = '<div class="nav-brand"><span class="logo">' + w.UI.brandMark() + '</span>' +
      '<div><div class="t1">FBI-WAF</div><div class="t2">控制台 v0.3</div></div></div>';

    for (var i = 0; i < groups.length; i++) {
      var g = groups[i] || {};
      var items = g.items || [];
      out += '<div class="nav-group"><div class="nav-group-label">' + E(g.g) + '</div>';
      for (var j = 0; j < items.length; j++) {
        var it = items[j] || {};
        var cls = 'nav-item' + (it.k === activeKey ? ' active' : '');
        out += '<a class="' + cls + '" href="#/' + E(it.k) + '" title="' + E(it.t) + '"' +
          (it.todo ? ' data-todo="1"' : '') + '>' +
          '<span class="ico">' + icon(it.icon) + '</span>' +
          '<span class="txt">' + E(it.t) + '</span>' +
          (it.badge ? '<span class="badge">' + E(it.badge) + '</span>' : '') +
          '</a>';
      }
      out += '</div>';
    }

    out += '<div class="nav-foot"><div class="row"><span>静态原型 v0.3</span><span>' +
      (isDemo() ? '演示数据' : '真实空态') + '</span></div></div>';
    nav.innerHTML = out;
  }

  /* ---------- 顶栏 ---------- */
  function renderTopbar(key) {
    var bar = d.querySelector('#topbar');
    if (!bar) return;
    if (key === 'login') { bar.innerHTML = ''; bar.style.display = 'none'; return; }
    bar.style.display = '';

    var it = navItem(key);
    var title = it ? it.t : (key === 'todo' ? '待实现' : key);
    var crumb = '<div class="crumb">' + E(groupOf(key) || '总览') + ' / <b>' + E(title) + '</b></div>';

    bar.innerHTML = crumb + '<span class="spacer"></span>' +
      '<span class="live"><span class="dot' + (isDemo() ? ' warn' : '') + '"></span>' +
      (isDemo() ? '演示数据' : '离线原型') + '</span>' +
      '<button class="btn sm" data-act="demo-toggle" title="切换演示数据（默认关闭）">演示数据：' +
      (isDemo() ? '开' : '关') + '</button>' +
      (isAuthed() ? '<button class="btn sm" data-act="logout">退出</button>' : '');
  }

  /* ---------- 页面挂载 ---------- */
  /* F1：render() 返回 mount 的 promise，并维护 mountedDone，供 __fbiwafDebug().ready 判定 */
  function render() {
    var key = hashKey();

    // 未登录：一律回登录页（hash 也改掉，避免地址栏与界面不一致）
    if (!isAuthed() && key !== 'login') { w.location.hash = '#/login'; return; }
    if (isAuthed() && key === 'login') { w.location.hash = '#/' + DEFAULT_ROUTE; return; }

    if (mountedCtx && typeof mountedCtx.onUnmount === 'function') {
      try { mountedCtx.onUnmount(); } catch (e) { /* 忽略清理异常 */ }
    }
    var page = pageOf(key);
    mountedKey = key;
    mountedCtx = null;
    mountedDone = false;
    acts = {};
    renderNav(key);
    renderTopbar(key);

    var view = d.querySelector('#view');
    if (!view) { mountedDone = true; return; }
    if (!page || typeof page.mount !== 'function') {
      view.innerHTML = '<div class="banner err">' + icon('alert') +
        '<div><b>路由未注册</b><div class="muted">' + E(key) + ' 没有对应的页面定义。</div></div></div>';
      mountedDone = true;
      return;
    }

    var state = states[key] || (states[key] = {});
    var ctx = { route: key, acts: acts, state: state };
    mountedCtx = ctx;
    var mine = ++mountToken;
    view.innerHTML = '';

    var out;
    try {
      out = page.mount(view, ctx);
    } catch (e) {
      view.innerHTML = '<div class="banner err">' + icon('alert') + '<div><b>页面渲染失败</b><div class="muted">' +
        E(e && e.message ? e.message : String(e)) + '</div></div></div>';
      mountedDone = true;
      return;
    }
    if (out && typeof out.then === 'function') {
      out.then(function () {
        if (mine === mountToken) mountedDone = true;
      }, function (e) {
        if (mine !== mountToken) return;   // 已被下一次渲染取代，别覆盖新页面
        view.innerHTML = '<div class="banner err">' + icon('alert') + '<div><b>页面渲染失败</b><div class="muted">' +
          E(e && e.message ? e.message : String(e)) + '</div></div></div>';
        mountedDone = true;
      });
      return out;
    }
    mountedDone = true;
    return Promise.resolve();
  }

  /* ---------- 演示数据开关（默认关）---------- */
  function toggleDemo() {
    var next = isDemo() ? 'normal' : 'demo';
    lsSet(DEMO_KEY, next);
    /* F4：UI.DB.get 读的是 ui.js 闭包里的 DEMO.mode，所以这里必须同步改那个对象；
       将来 ui.js 若改成读 DOM 态，这两处会脱钩，届时只保留 localStorage + UI.DEMO 之一 */
    if (UI.DEMO) UI.DEMO.mode = next;
    if (UI.toast) UI.toast(next === 'demo' ? '已切到演示数据（data.js 样本）' : '已回到真实空态', next === 'demo' ? 'warn' : 'ok');
    render();
  }

  /* ---------- 事件：一条委托够用，页面只声明 data-act ---------- */
  function onAct(name, el, ev) {
    if (name === 'logout') { setAuthed(false); return true; }
    if (name === 'demo-toggle') { toggleDemo(); return true; }
    var fn = acts[name];
    if (typeof fn === 'function') {
      try { fn(el, ev); } catch (e) {
        if (UI.toast) UI.toast('操作失败：' + (e && e.message ? e.message : e), 'err');
      }
      return true;
    }
    /* F2：页面还在 await 数据时动作表是空的，点按钮会静默无效 —— 给一句提示 */
    if (UI.toast) UI.toast('页面数据未就绪，请稍候再点', 'warn');
    return false;
  }

  function bind() {
    if (w.__fbiwafBound) return;
    w.__fbiwafBound = true;

    d.addEventListener('click', function (ev) {
      var t = ev.target;
      if (!t || !t.closest) return;
      var el = t.closest('[data-act]');
      if (!el || el.disabled) return;
      var name = el.getAttribute('data-act');
      if (!name) return;
      if (onAct(name, el, ev)) ev.preventDefault();
    });

    w.addEventListener('hashchange', function () { render(); });
  }

  /* ---------- 启动 ---------- */
  function start() {
    bind();
    if (!w.location.hash) {
      w.location.hash = isAuthed() ? '#/' + DEFAULT_ROUTE : '#/login';
    }
    render();
  }

  if (d.readyState === 'loading') {
    d.addEventListener('DOMContentLoaded', start);
  } else {
    start();
  }

  /* 自检口：node mock 环境里可直接取当前挂载的路由与动作表（浏览器里同样可用）*/
  w.__fbiwafDebug = function () {
    return {
      route: mountedKey,
      acts: Object.keys(acts || {}),
      mode: modeValue(),
      authed: isAuthed(),
      ready: mountedDone
    };
  };
})(window, document);
