// All API-controlled values enter the DOM as text or form values. This module
// intentionally has no HTML string renderer, inline handlers, or eval.
export function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
export function append(parent, ...children) {
  for (const child of children.flat()) if (child !== null && child !== undefined) parent.append(child);
  return parent;
}
const icons = {
  shield: ['M12 3 21 7v6c0 5-9 10-9 10S3 18 3 13V7Z', 'm8 12 3 3 5-6'],
  dashboard: ['M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z'],
  sites: ['M3 4h18v13H3zM8 21h8M12 17v4M3 8h18'],
  policy: ['M4 6h16M4 12h16M4 18h16M8 3v6M16 9v6M10 15v6'],
  alerts: ['M12 3 2 21h20ZM12 9v5M12 17v1'],
  acl: ['M12 3a4 4 0 1 0 0 8 4 4 0 0 0 0-8M4 21v-3c0-4 16-4 16 0v3'],
  rules: ['M5 3h14v18H5zM9 8h6M9 12h6M9 16h4'],
  subscribe: ['M4 9a8 8 0 0 1 14-4l2 3M20 3v5h-5M20 15a8 8 0 0 1-14 4l-2-3M4 21v-5h5'],
  probes: ['M9 3v4M15 3v4M7 7h10v5a5 5 0 0 1-10 0ZM12 17v5'],
  system: ['M3 4h18v13H3zM7 21h10M12 17v4M7 12l3-3 3 3 4-5'],
  refresh: ['M20 8a8 8 0 1 0 0 8M20 3v5h-5'],
  plus: ['M12 5v14M5 12h14'],
  arrow: ['M5 12h14m-5-5 5 5-5 5'],
  close: ['m6 6 12 12M6 18 18 6'],
  menu: ['M4 6h16M4 12h16M4 18h16'],
  logout: ['M9 3H4v18h5M9 12h12m-5-5 5 5-5 5'],
  check: ['m5 12 4 4L19 6'],
  activity: ['M2 12h5l3-8 4 16 3-8h5'],
  empty: ['M4 5h16v15H4zM4 14h5l2 3h2l2-3h5'],
  lock: ['M6 10h12v11H6zM8 10V7a4 4 0 0 1 8 0v3M12 14v3'],
};
export function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('aria-hidden', 'true'); svg.setAttribute('class', 'icon');
  for (const d of icons[name] || icons.shield) {
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path'); path.setAttribute('d', d); svg.append(path);
  }
  return svg;
}
export function button(text, onClick, cls = '', iconName) {
  const b = el('button', `btn ${cls}`); b.type = 'button';
  if (iconName) b.append(icon(iconName)); b.append(document.createTextNode(text));
  if (onClick) b.addEventListener('click', onClick);
  return b;
}
export function brand() {
  const mark = el('img', 'brand-symbol');
  mark.src = '/console-assets/brand.svg'; mark.alt = ''; mark.width = 40; mark.height = 40;
  return append(
    el('div', 'brand'),
    append(el('div', 'brand-mark'), mark),
    append(
      el('span', 'brand-text'),
      append(el('strong', 'brand-title'), el('span', '', 'FBI-WAF')),
      el('small', '', 'FUSION SECURITY')
    )
  );
}
export function badge(text, cls = '', dot = false) {
  const b = el('span', `badge ${cls}`); if (dot) b.append(el('span', 'dot')); b.append(document.createTextNode(String(text ?? '未知'))); return b;
}
export function notice(text, type = '') { return append(el('div', `notice ${type}`), icon(type === 'error' ? 'alerts' : 'shield'), el('span', '', text)); }
export function empty(title = '暂无数据', message = '当前尚未收到相关数据。') { return append(el('div', 'empty'), icon('empty'), el('h3', '', title), el('p', '', message)); }
export function loading(text = '正在读取实时数据…') { const n = append(el('div', 'loading'), el('span', 'spinner'), el('span', '', text)); n.setAttribute('role', 'status'); return n; }
export function panel(title, subtitle, content, action) {
  const head = append(el('div', 'panel-head'), append(el('div'), el('h2', '', title), subtitle ? el('p', '', subtitle) : null), action);
  return append(el('section', 'panel'), head, content);
}
export function field(label, value = '', options = {}) {
  const wrap = el('div', `field ${options.full ? 'full' : ''}`);
  const id = `f-${++field.sequence}`;
  const lab = el('label', '', label); lab.htmlFor = id;
  let input;
  if (options.choices) {
    input = el('select');
    for (const item of options.choices) { const [v, t] = Array.isArray(item) ? item : [item, item]; const o = el('option', '', t); o.value = v; input.append(o); }
  } else input = el(options.multiline ? 'textarea' : 'input');
  input.id = id; input.value = value ?? '';
  if (input.tagName === 'INPUT') input.type = options.type || 'text';
  for (const key of ['required', 'min', 'max', 'step', 'minLength', 'maxLength', 'pattern', 'placeholder', 'autocomplete', 'readOnly']) if (options[key] !== undefined) input[key] = options[key];
  if (options.rows) input.rows = options.rows;
  if (options.mono) input.classList.add('mono');
  wrap.append(lab, input);
  if (options.hint) { const hint = el('small', '', options.hint); hint.id = `${id}-hint`; input.setAttribute('aria-describedby', hint.id); wrap.append(hint); }
  return { wrap, input };
}
field.sequence = 0;
export function checkbox(text, checked, hint = '') {
  const input = el('input'); input.type = 'checkbox'; input.checked = !!checked;
  return { input, wrap: append(el('label', 'check'), input, append(el('span', '', text), hint ? el('small', '', hint) : null)) };
}
export function toggle(label, hint, checked) {
  const input = el('input'); input.type = 'checkbox'; input.checked = !!checked; input.setAttribute('role', 'switch'); input.setAttribute('aria-label', label);
  return { input, wrap: append(el('div', 'switch-row'), append(el('div'), el('label', '', label), el('p', '', hint)), input) };
}
export function table(headers, rows, emptyMessage) {
  if (!rows.length) return empty(emptyMessage || '暂无记录', '数据将随真实业务流量与配置更新出现。');
  const t = el('table'); const hr = el('tr'); headers.forEach(h => { const th = el('th', '', h); th.scope = 'col'; hr.append(th); });
  t.append(append(el('thead'), hr)); const body = el('tbody');
  rows.forEach(row => { const tr = el('tr'); row.forEach(value => { const td = el('td'); if (value instanceof Node) td.append(value); else td.textContent = value ?? '—'; tr.append(td); }); body.append(tr); });
  return append(el('div', 'table-scroll'), append(t, body));
}
export function jsonDetails(value, label = '查看完整服务端数据') { const n = el('details', 'json-details'); return append(n, el('summary', '', label), el('pre', '', JSON.stringify(value, null, 2))); }
export function number(value, digits = 0) { return typeof value === 'number' && Number.isFinite(value) ? value.toLocaleString('zh-CN', { maximumFractionDigits: digits }) : '—'; }
export function date(value) {
  if (!value) return '—'; const d = new Date(typeof value === 'number' ? value * 1000 : value);
  return Number.isNaN(d.getTime()) ? String(value) : d.toLocaleString('zh-CN', { hour12: false });
}
export function lines(value) { return String(value).split(/\r?\n/).map(x => x.trim()).filter(Boolean); }
export function list(value) { return Array.isArray(value) ? value : []; }
export function showDialog(title, content, cls = '') {
  const previous = document.activeElement; const dialog = el('dialog', `modal ${cls}`);
  const heading = el('h2', '', title); heading.id = `dialog-${++field.sequence}`; dialog.setAttribute('aria-labelledby', heading.id);
  const close = button('关闭', () => dialog.close(), 'quiet sm', 'close');
  append(dialog, append(el('div', 'modal-head'), heading, close), append(el('div', 'modal-body'), content));
  dialog.addEventListener('close', () => { dialog.remove(); if (previous?.isConnected) previous.focus(); }, { once: true });
  document.body.append(dialog); dialog.showModal(); return dialog;
}
export function confirmAction(title, message) {
  return new Promise(resolve => {
    const actions = el('div', 'form-actions');
    const dialog = showDialog(title, append(el('div'), el('p', 'help', message), actions), 'confirm');
    let accepted = false;
    actions.append(button('取消', () => dialog.close()), button('确认执行', () => { accepted = true; dialog.close(); }, 'danger'));
    dialog.addEventListener('close', () => resolve(accepted), { once: true });
    actions.firstChild.focus();
  });
}
export async function busy(buttonNode, action) {
  if (!buttonNode) return await action();
  if (buttonNode.disabled) return;
  const previous = buttonNode.textContent; buttonNode.disabled = true; buttonNode.setAttribute('aria-busy', 'true'); buttonNode.textContent = '正在处理…';
  try { return await action(); } finally { buttonNode.textContent = previous; buttonNode.disabled = false; buttonNode.removeAttribute('aria-busy'); }
}
export function formFeedback(form, error) {
  const old = form.querySelector('.form-feedback'); old?.remove();
  const box = notice(error.message || String(error), 'error'); box.classList.add('form-feedback'); box.tabIndex = -1; box.setAttribute('role', 'alert'); form.prepend(box); box.focus();
}
export function verdict(value) { return ({ 1: '放行', 2: '观察', 3: '阻断', ALLOW: '放行', OBSERVE: '观察', BLOCK: '阻断' })[value] || String(value ?? '未知'); }
export function verdictBadge(value) { return badge(verdict(value), value === 3 || value === 'BLOCK' ? 'bad' : value === 2 || value === 'OBSERVE' ? 'warn' : 'good'); }
export function riskBadge(value) { const labels = { 0: '未指定', 1: '信息', 2: '低危', 3: '中危', 4: '高危', 5: '严重' }; return badge(labels[value] || value || '未知', Number(value) >= 4 || /HIGH|CRITICAL/.test(value) ? 'bad' : Number(value) === 3 ? 'warn' : 'info'); }
export const sourceNames = { 1: '接入网关', 2: '规则引擎', 3: '语义引擎', 4: 'CMS 加固', 5: 'BOT / CC', 6: 'RASP', 7: 'HIPS', 8: '响应检测' };
