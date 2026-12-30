/* FBI-WAF 控制台 —— 基础件：图标、格式化、表格、图表、弹窗、提示、演示状态与数据层 */
(function (w) {
  'use strict';

  /* ---------- 图标（内联 SVG，离线可用） ---------- */
  const P = {
    shield: '<path d="M12 3l7 3v5c0 4.4-2.9 8.2-7 9.5-4.1-1.3-7-5.1-7-9.5V6l7-3z"/>',
    chart: '<path d="M4 19V5"/><path d="M4 19h16"/><path d="M8 16v-4"/><path d="M12 16V8"/><path d="M16 16v-6"/><path d="M20 16v-9"/>',
    apps: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
    attack: '<path d="M12 3l2.4 4.9 5.4.8-3.9 3.8.9 5.4-4.8-2.6-4.8 2.6.9-5.4L4.2 8.7l5.4-.8L12 3z"/>',
    list: '<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="3.5" cy="6" r="1.2"/><circle cx="3.5" cy="12" r="1.2"/><circle cx="3.5" cy="18" r="1.2"/>',
    speed: '<path d="M4 18a8 8 0 1 1 16 0"/><path d="M12 14l4-4"/><circle cx="12" cy="18" r="1.4"/>',
    robot: '<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 4v4"/><circle cx="9" cy="13" r="1.2"/><circle cx="15" cy="13" r="1.2"/><path d="M9.5 16.5h5"/>',
    user: '<circle cx="12" cy="8" r="3.6"/><path d="M4.5 20c1.4-3.4 4.2-5 7.5-5s6.1 1.6 7.5 5"/>',
    settings: '<circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.9.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.9 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.9l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.9-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.9V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
    search: '<circle cx="11" cy="11" r="6.5"/><path d="M16 16l4.5 4.5"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    trash: '<path d="M4 7h16"/><path d="M9 7V5h6v2"/><path d="M6 7l1 13h10l1-13"/><path d="M10 11v6M14 11v6"/>',
    edit: '<path d="M4 20h4l10-10-4-4L4 16v4z"/><path d="M13.5 6.5l4 4"/>',
    refresh: '<path d="M20 11a8 8 0 1 0-2.4 5.7"/><path d="M20 4v7h-7"/>',
    download: '<path d="M12 4v11"/><path d="M7 11l5 5 5-5"/><path d="M4 20h16"/>',
    upload: '<path d="M12 20V9"/><path d="M7 13l5-5 5 5"/><path d="M4 4h16"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7"/>',
    alert: '<path d="M12 4l9 16H3L12 4z"/><path d="M12 10v4"/><circle cx="12" cy="17" r=".9"/>',
    x: '<path d="M6 6l12 12M18 6L6 18"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
    down: '<path d="M6 9l6 6 6-6"/>',
    ext: '<path d="M14 4h6v6"/><path d="M20 4l-8 8"/><path d="M19 14v5a1 1 0 0 1-1 1H6a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
    key: '<circle cx="8" cy="15" r="4"/><path d="M11 12l8-8"/><path d="M16 4h4v4"/>',
    clock: '<circle cx="12" cy="12" r="8"/><path d="M12 8v4.5l3 2"/>',
    server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><circle cx="7" cy="7.5" r="1"/><circle cx="7" cy="16.5" r="1"/>',
    globe: '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17"/><path d="M12 3.5c2.6 2.3 4 5.3 4 8.5s-1.4 6.2-4 8.5c-2.6-2.3-4-5.3-4-8.5s1.4-6.2 4-8.5z"/>',
    filter: '<path d="M4 5h16l-6.5 8v6l-3-1.5V13L4 5z"/>',
    play: '<path d="M8 5l11 7-11 7V5z"/>',
    undo: '<path d="M4 9h9a5 5 0 0 1 0 10h-3"/><path d="M4 9l4-4"/><path d="M4 9l4 4"/>',
    folders: '<path d="M4 7a2 2 0 0 1 2-2h4l2 2h6a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7z"/>',
    book: '<path d="M5 4h9a3 3 0 0 1 3 3v13H8a3 3 0 0 1-3-3V4z"/><path d="M8 4v16"/>',
    bolt: '<path d="M13 3L5 14h5l-1 7 8-11h-5l1-7z"/>',
    eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/>',
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    clockEnd: '<path d="M4 12a8 8 0 1 1 8 8"/><path d="M4 12h4"/><path d="M4 12l3-3"/><path d="M4 12l3 3"/>'
  };

  function icon(name, cls) {
    const d = P[name] || P.shield;
    return '<svg class="ico ' + (cls || '') + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + d + '</svg>';
  }

  // Static original brand art; deliberately separate from functional UI icons.
  function brandMark() {
    return '<svg class="brand-symbol" viewBox="0 0 64 64" aria-hidden="true"><path d="M12 20H28L24 28H48L40 40H20L12 56H0Z" fill="currentColor"/><path d="M20 8H60L52 20H12ZM44 44H56L48 56H36Z" fill="#087F68"/></svg>';
  }

  /* ---------- 转义与格式化 ---------- */
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  }
  function num(n) {
    if (n == null || n === '') return '-';
    if (n >= 1e6) return (n / 1e6).toFixed(2) + 'M';
    if (n >= 1e4) return (n / 1e3).toFixed(1) + 'k';
    return String(n);
  }
  function comma(n) { return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ','); }
  function pct(a, b) { return b ? (a / b * 100).toFixed(a / b * 100 < 10 ? 2 : 1) + '%' : '0%'; }

  /* ---------- 结构件 ---------- */
  function card(title, sub, body, right) {
    return '<section class="card">' +
      '<div class="card-hd"><h2>' + esc(title) + '</h2>' + (sub ? '<span class="sub">' + esc(sub) + '</span>' : '') +
      '<span class="spacer"></span>' + (right || '') + '</div>' +
      '<div class="card-bd">' + body + '</div></section>';
  }

  function cardFlush(title, sub, body, right) {
    return '<section class="card">' +
      '<div class="card-hd"><h2>' + esc(title) + '</h2>' + (sub ? '<span class="sub">' + esc(sub) + '</span>' : '') +
      '<span class="spacer"></span>' + (right || '') + '</div>' +
      '<div class="card-bd flush">' + body + '</div></section>';
  }

  function kpi(label, value, sub, iconName) {
    return '<div class="kpi"><div class="k">' + (iconName ? icon(iconName) : '') + esc(label) + '</div>' +
      '<div class="v">' + value + '</div><div class="d">' + (sub || '') + '</div></div>';
  }

  function table(cols, rows, opts) {
    opts = opts || {};
    const aria = (opts.label ? esc(opts.label) : '') + '数据表（可横向滚动）';
    const head = '<thead><tr>' + cols.map(c => '<th scope="col" class="' + (c.num ? 'num' : '') + '" style="' + (c.w ? 'width:' + c.w : '') + '">' + esc(c.label) + '</th>').join('') + '</tr></thead>';
    const body = rows.map((r, i) => '<tr' + (opts.rowAttr ? ' ' + opts.rowAttr(r, i) : '') + '>' + cols.map(c => {
      const v = c.render ? c.render(r, i) : esc(r[c.k]);
      return '<td class="' + (c.num ? 'num' : '') + (c.cls ? ' ' + c.cls : '') + '">' + v + '</td>';
    }).join('') + '</tr>').join('');
    return '<div class="tbl-wrap" tabindex="0" role="region" aria-label="' + aria + '"><table class="tbl">' + head + '<tbody>' + body + '</tbody></table></div>';
  }

  function pager(page, size, total, act) {
    const pages = Math.max(1, Math.ceil(total / size));
    const btn = (p, label, on) => '<button data-act="' + act + '" data-page="' + p + '"' + (on ? ' class="on"' : '') + (p < 1 || p > pages ? ' disabled' : '') + '>' + label + '</button>';
    let list = '';
    const show = [];
    for (let p = 1; p <= pages; p++) {
      if (p === 1 || p === pages || (p >= page - 1 && p <= page + 1)) show.push(p);
      else if (show[show.length - 1] !== '…') show.push('…');
    }
    show.forEach(p => { list += p === '…' ? '<button disabled>…</button>' : btn(p, p, p === page); });
    return '<div class="pager"><span>共 ' + comma(total) + ' 条 · 每页 ' + size + ' 条</span>' +
      '<span class="pages">' + btn(page - 1, '上一页') + list + btn(page + 1, '下一页') + '</span></div>';
  }

  function skeletonTable(rows) {
    rows = rows || 6;
    let s = '<div class="card-bd">';
    for (let i = 0; i < rows; i++) s += '<div class="sk sk-row" style="width:' + (96 - (i % 3) * 9) + '%"></div>';
    return s + '</div>';
  }

  function skeletonKpi(n) {
    let s = '<div class="grid kpi">';
    for (let i = 0; i < (n || 6); i++) s += '<div class="kpi"><div class="sk sk-row" style="width:52%"></div><div class="sk sk-kpi" style="height:22px;margin-top:8px;width:70%"></div><div class="sk sk-row" style="width:40%;margin-top:8px"></div></div>';
    return s + '</div>';
  }

  function empty(opts) {
    opts = opts || {};
    const acts = (opts.actions || []).map(a => '<button class="btn ' + (a.primary ? 'primary' : '') + '" data-act="' + a.act + '"' + (a.data ? ' ' + a.data : '') + '>' + esc(a.label) + '</button>').join('');
    return '<div class="empty">' + icon(opts.icon || 'folders', 'art') +
      '<h3>' + esc(opts.title || '暂无数据') + '</h3>' +
      '<p>' + esc(opts.desc || '') + '</p>' +
      (acts ? '<div class="acts">' + acts + '</div>' : '') + '</div>';
  }

  function errorBox(msg, act) {
    return '<div class="banner err">' + icon('alert') +
      '<div><b>加载失败</b><div class="muted" style="margin-top:2px">' + esc(msg || '网络异常') + '</div></div>' +
      '<span class="spacer"></span>' +
      '<button class="btn sm" data-act="' + (act || 'reload') + '">' + icon('refresh') + '重试</button></div>';
  }

  function tabs(items, active, act) {
    return '<div class="tabs" role="tablist">' + items.map(t =>
      '<button role="tab" aria-selected="' + (t.k === active) + '" class="' + (t.k === active ? 'on' : '') + '" data-act="' + act + '" data-tab="' + esc(t.k) + '">' + esc(t.label) + '</button>'
    ).join('') + '</div>';
  }

  function seg(name, options, value, act) {
    return '<div class="seg" data-seg="' + esc(name) + '">' + options.map(o => {
      const k = typeof o === 'string' ? o : o.k, l = typeof o === 'string' ? o : o.label;
      return '<button data-act="' + act + '" data-seg-key="' + esc(name) + '" data-value="' + esc(k) + '" class="' + (k === value ? 'on' : '') + '">' + esc(l) + '</button>';
    }).join('') + '</div>';
  }

  function sw(name, checked, label, act) {
    return '<label class="sw"><input type="checkbox" data-act="' + act + '" data-sw="' + esc(name) + '"' + (checked ? ' checked' : '') + '>' +
      '<span class="track"></span>' + (label ? '<span class="sw-label">' + esc(label) + '</span>' : '') + '</label>';
  }

  function barList(items, opts) {
    opts = opts || {};
    const max = Math.max.apply(null, items.map(i => i.v).concat([1]));
    return '<div class="barlist">' + items.map(i =>
      '<div class="row"><span class="lbl" title="' + esc(i.k) + '">' + esc(i.k) + '</span>' +
      '<span class="bar"><i style="width:' + Math.max(2, i.v / max * 100) + '%' + (opts.color ? ';background:' + opts.color : '') + '"></i></span>' +
      '<span class="val">' + esc(opts.fmt ? opts.fmt(i.v) : num(i.v)) + '</span></div>'
    ).join('') + '</div>';
  }

  function geoList(items) {
    const max = Math.max.apply(null, items.map(i => i.v).concat([1]));
    return '<div class="geo">' + items.map(i =>
      '<div class="row"><span class="nowrap">' + esc(i.k) + '</span>' +
      '<span class="bar"><i style="width:' + Math.max(3, i.v / max * 100) + '%"></i></span>' +
      '<span class="v">' + num(i.v) + '</span></div>'
    ).join('') + '</div>';
  }

  /* 折线图：纯 SVG，无依赖 */
  function lineChart(series, opts) {
    opts = opts || {};
    const W = 640, H = opts.h || 160, padL = 34, padR = 8, padT = 10, padB = 20;
    const all = series.reduce((a, s) => a.concat(s.data), []);
    const max = Math.max.apply(null, all.concat([1]));
    const n = Math.max(2, series[0].data.length);
    const x = i => padL + i * (W - padL - padR) / (n - 1);
    const y = v => padT + (1 - v / max) * (H - padT - padB);
    let grid = '';
    for (let g = 0; g <= 3; g++) {
      const gy = padT + g * (H - padT - padB) / 3;
      const val = Math.round(max * (1 - g / 3));
      grid += '<line x1="' + padL + '" y1="' + gy + '" x2="' + (W - padR) + '" y2="' + gy + '" stroke="#eef2f7" stroke-width="1"/>' +
        '<text x="' + (padL - 6) + '" y="' + (gy + 3) + '" text-anchor="end" font-size="9" fill="#93a1b1">' + val + '</text>';
    }
    let paths = '';
    series.forEach((s, si) => {
      const color = s.color || (si === 0 ? '#1f6feb' : '#c0392b');
      const d = s.data.map((v, i) => (i ? 'L' : 'M') + x(i).toFixed(1) + ' ' + y(v).toFixed(1)).join(' ');
      const area = d + ' L' + x(n - 1).toFixed(1) + ' ' + (H - padB) + ' L' + x(0).toFixed(1) + ' ' + (H - padB) + ' Z';
      if (s.fill) paths += '<path d="' + area + '" fill="' + color + '" opacity=".08"/>';
      paths += '<path d="' + d + '" fill="none" stroke="' + color + '" stroke-width="1.8" stroke-linejoin="round" stroke-linecap="round"/>';
    });
    const labels = (opts.labels || []).map((l, i) => ({ l: l, i: i })).filter(o => o.i % Math.ceil(n / 8) === 0)
      .map(o => '<text x="' + x(o.i).toFixed(1) + '" y="' + (H - 5) + '" text-anchor="middle" font-size="9" fill="#93a1b1">' + esc(o.l) + '</text>').join('');
    const legend = '<div class="legend">' + series.map(s => '<span><i style="background:' + (s.color || '#1f6feb') + '"></i>' + esc(s.name) + '</span>').join('') + '</div>';
    return '<svg class="chart" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="none" role="img" aria-label="趋势图">' + grid + paths + labels + '</svg>' + legend;
  }

  function donut(items, size) {
    size = size || 132;
    const total = items.reduce((a, i) => a + i.v, 0) || 1;
    const r = size / 2 - 10, c = 2 * Math.PI * r;
    const colors = ['#1f6feb', '#e0a300', '#c0392b', '#12855b', '#7a5af8', '#0e9aa7'];
    let off = 0, parts = '';
    items.forEach((it, i) => {
      const len = it.v / total * c;
      parts += '<circle cx="' + size / 2 + '" cy="' + size / 2 + '" r="' + r + '" fill="none" stroke="' + colors[i % colors.length] + '" stroke-width="14"' +
        ' stroke-dasharray="' + len.toFixed(1) + ' ' + (c - len).toFixed(1) + '" stroke-dashoffset="' + (-off).toFixed(1) + '" transform="rotate(-90 ' + size / 2 + ' ' + size / 2 + ')"/>';
      off += len;
    });
    const legend = items.map((it, i) => '<div class="hstack" style="justify-content:space-between"><span class="muted"><i style="display:inline-block;width:8px;height:8px;border-radius:2px;background:' + colors[i % colors.length] + ';margin-right:6px"></i>' + esc(it.k) + '</span><b>' + num(it.v) + '</b></div>').join('');
    return '<div class="hstack" style="gap:18px;align-items:center;flex-wrap:nowrap">' +
      '<svg width="' + size + '" height="' + size + '" viewBox="0 0 ' + size + ' ' + size + '">' + parts +
      '<text x="' + size / 2 + '" y="' + (size / 2 - 2) + '" text-anchor="middle" font-size="11" fill="#6b7a8c">合计</text>' +
      '<text x="' + size / 2 + '" y="' + (size / 2 + 15) + '" text-anchor="middle" font-size="15" font-weight="700" fill="#16202c">' + num(total) + '</text></svg>' +
      '<div style="flex:1;display:flex;flex-direction:column;gap:6px;font-size:12px">' + legend + '</div></div>';
  }

  /* ---------- 弹窗 ---------- */
  const modalRoot = () => document.getElementById('modal-root');
  let modalSeq = 0;

  function openModal(opts) {
    const id = 'm' + (++modalSeq);
    const back = document.createElement('div');
    back.className = 'modal-back';
    back.dataset.modal = id;
    back.innerHTML = '<div class="modal ' + (opts.size || '') + '" role="dialog" aria-modal="true" aria-labelledby="' + id + '-t">' +
      '<div class="modal-hd"><div><h3 id="' + id + '-t">' + esc(opts.title) + '</h3>' + (opts.desc ? '<p>' + esc(opts.desc) + '</p>' : '') + '</div>' +
      '<button class="x" data-close="1" aria-label="关闭">' + icon('x') + '</button></div>' +
      '<div class="modal-bd">' + (opts.body || '') + '</div>' +
      (opts.footer === null ? '' : '<div class="modal-ft">' + (opts.footer || '<button class="btn" data-close="1">关闭</button>') + '</div>') +
      '</div>';
    modalRoot().appendChild(back);
    const modal = back.querySelector('.modal');
    const close = () => { back.remove(); document.removeEventListener('keydown', onKey); if (opts.onClose) opts.onClose(); };
    const onKey = e => {
      if (e.key === 'Escape') { e.preventDefault(); if (opts.escClose !== false) close(); }
      if (e.key === 'Tab') {
        const f = modal.querySelectorAll('button,[href],input,select,textarea,[tabindex]:not([tabindex="-1"])');
        if (!f.length) return;
        const first = f[0], last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    back.addEventListener('click', e => {
      if (e.target === back) return close();
      const t = e.target.closest('[data-close]');
      if (t) close();
      const sub = e.target.closest('[data-act]');
      if (sub && opts.onAct) opts.onAct(sub.getAttribute('data-act'), sub, { close: close, modal: modal });
    });
    document.addEventListener('keydown', onKey);
    setTimeout(() => {
      const first = modal.querySelector('input,select,textarea,button.primary,button');
      if (first) first.focus();
    }, 30);
    return { close: close, el: modal, back: back };
  }

  function confirmDialog(opts) {
    return new Promise(resolve => {
      let settled = false;
      const need = opts.requireText;
      const body = (opts.danger !== false ? '<div class="danger-box"><b>' + esc(opts.warnTitle || '此操作不可撤销') + '</b>' +
        (opts.bullets && opts.bullets.length ? '<ul>' + opts.bullets.map(b => '<li>' + esc(b) + '</li>').join('') + '</ul>' : '') + '</div>' : '') +
        (opts.body || '') +
        (need ? '<div class="field" style="margin-top:12px"><label>请输入 <code>' + esc(need) + '</code> 以确认</label>' +
          '<input class="input mono" id="cf-text" autocomplete="off" placeholder="' + esc(need) + '"><div class="err" id="cf-err" style="display:none">输入不一致，无法继续</div></div>' : '');
      const m = openModal({
        title: opts.title,
        desc: opts.desc,
        size: opts.size,
        body: body,
        escClose: true,
        footer: '<div class="left"><button class="btn" data-close="1">' + esc(opts.cancelText || '取消') + '</button></div>' +
          '<button class="btn ' + (opts.danger !== false ? 'danger solid' : 'primary') + '" id="cf-ok"' + (need ? ' disabled' : '') + '>' + esc(opts.okText || '确认') + '</button>',
        onClose: () => { if (!settled) { settled = true; resolve(false); } }
      });
      const ok = m.el.querySelector('#cf-ok');
      const txt = m.el.querySelector('#cf-text');
      if (txt) {
        txt.addEventListener('input', () => {
          const good = txt.value.trim() === need;
          ok.disabled = !good;
          m.el.querySelector('#cf-err').style.display = (txt.value && !good) ? 'block' : 'none';
          txt.classList.toggle('invalid', !!txt.value && !good);
        });
      }
      ok.addEventListener('click', () => {
        if (ok.disabled) return;
        settled = true;
        m.close();
        resolve(true);
      });
    });
  }

  /* ---------- 提示 ---------- */
  function toast(msg, kind, ms) {
    const root = document.getElementById('toast-root');
    const t = document.createElement('div');
    t.className = 'toast ' + (kind || 'ok');
    t.innerHTML = icon(kind === 'err' ? 'alert' : kind === 'warn' ? 'alert' : 'check') + '<div>' + esc(msg) + '</div>';
    root.appendChild(t);
    setTimeout(() => { t.style.transition = 'opacity .2s'; t.style.opacity = '0'; setTimeout(() => t.remove(), 220); }, ms || 2600);
  }

  /* ---------- 演示状态与数据层 ---------- */
  const DEMO = { mode: localStorage.getItem('fbiwaf.demo') || 'normal' };

  const DB = {
    get(key) {
      return new Promise((resolve, reject) => {
        const slow = DEMO.mode === 'slow';
        const delay = slow ? 2400 : 380;
        setTimeout(() => {
          if (DEMO.mode === 'fail') return reject(new Error('控制台与 fbiwaf-core 的连接超时（10s），请检查服务状态后重试'));
          const emptyMode = DEMO.mode === 'empty';
          const v = key.split('.').reduce((o, k) => (o == null ? o : o[k]), w.DB_DATA);
          if (emptyMode) {
            if (Array.isArray(v)) return resolve([]);
            if (v && typeof v === 'object') {
              const clone = JSON.parse(JSON.stringify(v));
              Object.keys(clone).forEach(k => { if (Array.isArray(clone[k])) clone[k] = []; });
              return resolve(clone);
            }
            return resolve(null);
          }
          resolve(v === undefined ? null : JSON.parse(JSON.stringify(v)));
        }, delay);
      });
    }
  };

  /* 表格列定义复用小工具 */
  function tag(text, kind, dot) {
    return '<span class="tag ' + (kind || '') + '">' + (dot ? '<span class="dot"></span>' : '') + esc(text) + '</span>';
  }

  w.UI = {
    icon, brandMark, esc, num, comma, pct, card, cardFlush, kpi, table, pager, skeletonTable, skeletonKpi,
    empty, errorBox, tabs, seg, sw, barList, geoList, lineChart, donut, openModal, confirmDialog, toast, tag, DEMO, DB
  };
})(window);
