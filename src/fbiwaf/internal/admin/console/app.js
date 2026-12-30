import { api, setCredentials, clearCredentials, isAuthenticated } from './api.js';
import { el, append, icon, button, brand, badge, notice, loading, busy } from './ui.js';
import { pageInfo, renderPage } from './pages.js';
import { readOnlyPageInfo, readOnlyNavItems, isReadOnly, readOnlyRoute, renderReadOnlyPage } from './readonly.js';

const app = document.getElementById('app');
const state = { user: '', principal: null, pageVersion: 0, abort: null, main: null, notices: null, flash: null };
const navTree = [
  { type: 'item', key: 'dashboard', icon: 'dashboard', label: '监控大屏' },
  {
    type: 'group', id: 'grp_stats', icon: 'activity', label: '统计报表', open: true,
    items: [
      ['statistics', 'activity', '数据统计'],
      ['analytics', 'activity', '流量分析'],
      ['posture', 'shield', '安全态势'],
      ['report', 'rules', '防护报告'],
    ],
  },
  {
    type: 'group', id: 'grp_sites', icon: 'sites', label: '防护应用', open: true,
    items: [
      ['sites', 'sites', '应用管理'],
      ['site_detail', 'sites', '应用详情'],
      ['tamper', 'shield', '网页防篡改'],
    ],
  },
  {
    type: 'group', id: 'grp_attack', icon: 'alerts', label: '攻击防护', open: true,
    items: [
      ['events', 'alerts', '攻击事件与日志'],
      ['alerts', 'alerts', '融合告警'],
      ['semantic', 'shield', '语义分析模块'],
      ['zeroday', 'shield', '0day 纵深免疫'],
      ['cms_patches', 'rules', '加强规则 / CMS'],
      ['crs4', 'rules', '核心规则引擎'],
      ['rules', 'rules', '底层 SecRule 中心'],
      ['custom_rules', 'rules', '自定义规则'],
      ['acl', 'acl', '黑白名单'],
      ['ip_groups', 'acl', 'IP 组与 JA4'],
    ],
  },
  {
    type: 'group', id: 'grp_flood', icon: 'shield', label: '高频访问限制', open: false,
    items: [
      ['traffic', 'activity', 'CC 与频率限制'],
      ['captcha', 'shield', '人机验证'],
      ['geo_bot', 'acl', '地区与假蜘蛛'],
      ['settings', 'policy', '拦截页面与设置'],
    ],
  },
  {
    type: 'group', id: 'grp_auth', icon: 'lock', label: '身份认证', open: false,
    items: [
      ['site_auth', 'lock', '站点身份认证'],
      ['approvals', 'rules', '审批记录'],
      ['users', 'acl', '用户与权限组'],
    ],
  },
  {
    type: 'group', id: 'grp_runtime', icon: 'probes', label: '纵深与集群', open: false,
    items: [
      ['policy', 'policy', '融合策略'],
      ['policy_ir', 'policy', 'PolicyIR 快照'],
      ['probes', 'probes', 'RASP / HIPS / 集群'],
      ['baseline', 'activity', '行为基线与自学习'],
      ['autoevolve', 'activity', '全防御自迭代中心'],
      ['dlp_cloak', 'shield', '响应 DLP 与源站隐身'],
      ['samples', 'rules', '样本与反馈'],
      ['ai_ops', 'activity', 'AI 维护中心'],
    ],
  },
  {
    type: 'group', id: 'grp_sys', icon: 'system', label: '通用配置', open: false,
    items: [
      ['certs', 'shield', '证书管理 (ACME)'],
      ['feedhub', 'subscribe', '规则与情报订阅'],
      ['ops', 'policy', '运维与外发'],
      ['tools', 'shield', '安全工具箱'],
      ['system', 'system', '系统信息'],
    ],
  },
];
const navGroupOf = {};
navTree.forEach(entry => {
  if (entry.type === 'group') entry.items.forEach(([k]) => { navGroupOf[k] = entry.id; });
});
const announce = text => { document.getElementById('announcer').textContent = text; };

function login(message = '') {
  state.abort?.abort(); state.pageVersion++; state.main = null; state.notices = null; state.flash = null; shellEvents?.abort(); clearCredentials(); state.user = ''; state.principal = null;
  document.querySelectorAll('dialog.modal').forEach(dialog => dialog.close());
  const visual = el('section', 'login-visual');
  const copy = append(el('div', 'login-copy'), el('div', 'eyebrow', 'UNIFIED APPLICATION SECURITY'), append(el('h1'), document.createTextNode('从流量到运行时，'), el('br'), el('span', '', '让每一次裁决有据可循。')), el('p', '', '融合语义、规则与运行时证据，以统一策略连接每一个业务入口。'), append(el('div', 'login-diagram'), append(el('div', 'flow'), el('span', '', '业务流量'), el('i', '', '→'), el('span', '', '多模块检测'), el('i', '', '→'), el('span', '', '融合裁决')), append(el('div', 'login-diagram-note'), badge('TRACE 贯穿全链路', 'good'), badge('策略热更新', 'good'))));
  append(visual, brand(), copy, el('div', 'login-foot', 'FBI-WAF · 一体化融合 Web 应用防火墙'));
  const card = el('section', 'login-card'); const feedback = el('div');
  if (message) feedback.append(notice(message, 'warning'));
  const heading = el('h2', '', '登录安全控制台'); heading.id = 'login-title';
  const form = el('form'); form.setAttribute('aria-labelledby', heading.id);
  function loginField(label, id, type, autocomplete) {
    const wrap = el('div', 'field'); const lab = el('label', '', label); lab.htmlFor = id; const input = el('input'); input.id = id; input.name = id; input.type = type; input.autocomplete = autocomplete; input.required = true; input.maxLength = 512; return { input, wrap: append(wrap, lab, input) };
  }
  const user = loginField('管理账户', 'username', 'text', 'username'); const pass = loginField('登录密码', 'password', 'password', 'current-password');
  const submit = button('安全登录', null, 'primary', 'arrow'); submit.type = 'submit';
  append(form, user.wrap, pass.wrap, submit);
  append(card, heading, el('p', '', '使用已配置的管理账户访问真实防护数据。'), feedback, form, append(el('div', 'login-note'), append(el('p'), icon('lock'), document.createTextNode(' 通过同源 API 进行 Basic 身份验证。')), el('p', '', '凭据只保存在当前页面内存中，刷新或退出后需重新登录。'), append(el('p', 'api-origin'), document.createTextNode('当前服务：'), el('strong', '', location.origin))));
  app.replaceChildren(append(el('main', 'login-page'), visual, append(el('div', 'login-form-area'), card)));
  form.addEventListener('submit', async event => {
    event.preventDefault(); if (!form.reportValidity()) return;
    await busy(submit, async () => {
      feedback.replaceChildren();
      state.abort?.abort(); state.abort = new AbortController(); const revision = ++state.pageVersion;
      const active = () => revision === state.pageVersion && form.isConnected;
      try {
        setCredentials(user.input.value.trim(), pass.input.value);
        const principal = await api('/api/v1/auth/me', { signal: state.abort.signal });
        if (!active()) return;
        if (!principal || typeof principal.id !== 'string' || typeof principal.user !== 'string' || !['admin', 'auditor', 'analyst'].includes(principal.role)) throw new Error('身份信息无效或角色不受支持，请联系管理员。');
        state.principal = principal; state.user = principal.user; pass.input.value = ''; shell();
      } catch (error) {
        if (!active()) return;
        clearCredentials(); pass.input.value = ''; feedback.replaceChildren(notice(error.message, 'error')); feedback.firstChild.setAttribute('role', 'alert'); pass.input.focus();
      }
    });
  });
  // No API calls are made until the user submits credentials.
  user.input.focus();
}

function shell() {
  const sidebar = el('aside', 'sidebar'); sidebar.id = 'navigation';
  const backdrop = el('div', 'sl-sidebar-backdrop');
  backdrop.setAttribute('aria-hidden', 'true');
  const nav = el('nav'); nav.setAttribute('aria-label', '主要导航');
  const restricted = isReadOnly(state.principal);

  const setDrawerOpen = open => {
    sidebar.classList.toggle('open', open);
    backdrop.classList.toggle('open', open);
    menu.setAttribute('aria-expanded', String(open));
  };

  const makeLink = ([key, image, label]) => {
    const link = append(el('a', 'nav-link'), icon(image), el('span', '', label));
    link.href = `#/${key}`;
    link.dataset.page = key;
    link.title = label;
    link.addEventListener('click', () => setDrawerOpen(false));
    return link;
  };
  if (restricted) {
    nav.append(el('div', 'nav-label', '只读审计空间'));
    readOnlyNavItems.forEach(item => nav.append(makeLink(item)));
  } else {
    navTree.forEach(entry => {
      if (entry.type === 'item') {
        nav.append(makeLink([entry.key, entry.icon, entry.label]));
        return;
      }
      const grp = el('div', `sl-nav-group${entry.open ? ' open' : ''}`);
      grp.dataset.groupId = entry.id;
      const btn = el('button', 'sl-nav-group-btn');
      btn.type = 'button';
      btn.setAttribute('aria-expanded', String(!!entry.open));
      append(btn, append(el('span', 'sl-nav-group-left'), icon(entry.icon), el('span', '', entry.label)), el('span', 'sl-nav-chevron', '›'));
      const children = el('div', 'sl-nav-children');
      entry.items.forEach(it => children.append(makeLink(it)));
      btn.addEventListener('click', () => {
        if (sidebar.classList.contains('collapsed')) {
          sidebar.classList.remove('collapsed');
          grp.classList.add('open');
          btn.setAttribute('aria-expanded', 'true');
          return;
        }
        const opened = grp.classList.toggle('open');
        btn.setAttribute('aria-expanded', String(opened));
      });
      append(grp, btn, children);
      nav.append(grp);
    });
  }
  const brandNode = brand();
  brandNode.querySelector('.brand-title')?.append(el('i', 'sl-edition-tag', 'PRO'));
  const drawerCloseBtn = button('', () => {
    if (sidebar.classList.contains('open')) {
      setDrawerOpen(false);
      menu.focus();
    } else {
      const next = !sidebar.classList.contains('collapsed');
      sidebar.classList.toggle('collapsed', next);
    }
  }, 'quiet sm sl-sidebar-close', 'close');
  drawerCloseBtn.title = '收起左侧菜单';
  drawerCloseBtn.setAttribute('aria-label', '收起左侧菜单');
  brandNode.append(drawerCloseBtn);

  append(sidebar, brandNode, nav, append(el('div', 'sidebar-foot'), badge('FBI-WAF 内核 · v2.3.0', 'good', true)));

  const collapseBtn = button('', () => {
    if (window.innerWidth <= 980) {
      setDrawerOpen(!sidebar.classList.contains('open'));
      return;
    }
    const next = !sidebar.classList.contains('collapsed');
    sidebar.classList.toggle('collapsed', next);
    collapseBtn.title = next ? '展开侧栏' : '收起侧栏';
  }, 'quiet sm sl-collapse-btn', 'menu');
  collapseBtn.title = '收起侧栏';
  collapseBtn.setAttribute('aria-label', '切换侧栏展开状态');

  const menu = button('导航', () => setDrawerOpen(!sidebar.classList.contains('open')), 'mobile-toggle quiet', 'menu');
  menu.setAttribute('aria-controls', sidebar.id);
  menu.setAttribute('aria-expanded', 'false');
  backdrop.addEventListener('click', () => setDrawerOpen(false));

  const breadcrumb = append(el('div', 'breadcrumb'), el('span', '', 'FBI-WAF'), el('span', '', '/'), el('strong', '', '监控大屏')); breadcrumb.lastChild.id = 'breadcrumb-page';

  const bigscreenBtn = button('防护大屏', () => navigate('screen'), 'sm primary sl-top-screen', 'activity');
  const themeBtn = button(document.documentElement.dataset.theme === 'dark' ? '明亮主题' : '暗黑主题', () => {
    const dark = document.documentElement.dataset.theme !== 'dark';
    document.documentElement.dataset.theme = dark ? 'dark' : 'light';
    themeBtn.textContent = dark ? '明亮主题' : '暗黑主题';
  }, 'quiet sm sl-top-theme');
  const approveBtn = button('审批', () => navigate('approvals'), 'quiet sm sl-top-approve', 'rules');

  const currentUser = el('span', 'user-name small', restricted ? `${state.user} · ${state.principal.role}（只读）` : state.user); const avatar = el('span', 'avatar', state.user.slice(0, 1).toUpperCase()); avatar.setAttribute('aria-hidden', 'true');
  const logout = button('退出', () => { login('已退出管理会话，内存凭据已清除。'); announce('已退出登录'); }, 'quiet sm sl-top-logout', 'logout');
  const statusPill = badge('阻断运行中', 'good sl-top-status', true);
  const top = append(el('header', 'topbar'), append(el('div', 'row sl-top-left'), menu, collapseBtn, breadcrumb), append(el('div', 'top-actions'), bigscreenBtn, approveBtn, themeBtn, statusPill, el('span', 'separator'), avatar, currentUser, logout));
  const main = el('main', 'workspace'); main.id = 'main'; main.tabIndex = -1; state.main = main;
  app.replaceChildren(backdrop, sidebar, append(el('div', 'shell'), top, main));
  document.addEventListener('keydown', event => { if (event.key === 'Escape' && sidebar.classList.contains('open')) { setDrawerOpen(false); menu.focus(); } }, { once: false, signal: shellController().signal });
  route();
}
let shellEvents = null;
function shellController() { shellEvents?.abort(); shellEvents = new AbortController(); return shellEvents; }

function parseRoute() {
  const raw = location.hash.replace(/^#\/?/, ''); const at = raw.indexOf('?');
  const candidate = at >= 0 ? raw.slice(0, at) : raw;
  const name = isReadOnly(state.principal) ? readOnlyRoute(candidate) : Object.hasOwn(pageInfo, candidate) ? candidate : 'dashboard';
  if (isReadOnly(state.principal) && candidate !== name) { history.replaceState(null, '', '#/sites'); return { name, params: new URLSearchParams() }; }
  return { name, params: new URLSearchParams(at >= 0 ? raw.slice(at + 1) : '') };
}
function navigate(name, args = {}) {
  const query = new URLSearchParams(); for (const [k, v] of Object.entries(args)) if (v !== undefined && v !== null && v !== '') query.set(k, v);
  const next = `#/${name}${query.size ? '?' + query : ''}`;
  if (location.hash === next) route(); else location.hash = next;
}
function toast(message, type = 'success') {
  state.flash = { message, type };
  if (!state.notices?.isConnected) return;
  const n = notice(message, type); n.setAttribute('role', type === 'error' ? 'alert' : 'status'); state.notices.replaceChildren(n); announce(message);
}
async function route() {
  if (!isAuthenticated() || !state.main) return;
  state.abort?.abort(); state.abort = new AbortController(); const revision = ++state.pageVersion;
  document.querySelectorAll('dialog.modal').forEach(dialog => dialog.close());
  const restricted = isReadOnly(state.principal);
  const { name, params } = parseRoute(); const info = (restricted ? readOnlyPageInfo : pageInfo)[name]; const target = el('div'); target.append(loading());
  const head = el('div', 'page-head');
  const refresh = button('刷新数据', async event => { await busy(event.currentTarget, route); }, '', 'refresh');
  append(head, append(el('div'), el('div', 'eyebrow', info[2]), el('h1', '', info[0]), el('p', '', info[1])), append(el('div', 'actions'), refresh));
  state.notices = el('div', 'page-notices'); state.main.replaceChildren(head, state.notices, target);
  if (state.flash) { const { message, type } = state.flash; state.flash = null; state.notices.append(notice(message, type)); }
  document.title = `${info[0]} · FBI-WAF`;
  document.getElementById('breadcrumb-page').textContent = info[0];
  document.querySelectorAll('.nav-link').forEach(link => { if (link.dataset.page === name) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current'); });
  const parentGroupId = navGroupOf[name];
  if (parentGroupId) {
    const grp = document.querySelector(`.sl-nav-group[data-group-id="${parentGroupId}"]`);
    if (grp) {
      grp.classList.add('open');
      grp.querySelector('.sl-nav-group-btn')?.setAttribute('aria-expanded', 'true');
    }
  }
  const active = () => isAuthenticated() && revision === state.pageVersion;
  const signal = state.abort.signal;
  const ctx = { get: path => api(path, { signal }), active, params, navigate, reload: route, toast, expire: message => login(message) };
  try {
    if (restricted) await renderReadOnlyPage(name, target, ctx);
    else await renderPage(name, target, ctx);
    if (active()) announce(`${info[0]}已加载`);
  }
  catch (error) {
    if (!active()) return;
    if (error.status === 401) { login(error.message); return; }
    const retry = button('重试', route, '', 'refresh');
    target.replaceChildren(append(el('section', 'panel page-error'), append(el('div', 'panel-body stack'), notice(error.message, 'error'), el('p', 'help', '本页面数据读取失败。未使用演示数据，也未推断操作成功。'), append(el('div', 'actions'), retry, error.status === 403 ? button('切换账户', () => login('请使用具有访问权限的管理账户。')) : null))));
    announce(`${info[0]}加载失败`);
  }
}
window.addEventListener('hashchange', () => { if (isAuthenticated()) route(); });
window.addEventListener('pagehide', () => { clearCredentials(); state.abort?.abort(); state.pageVersion++; state.principal = null; shellEvents?.abort(); document.querySelectorAll('dialog.modal').forEach(dialog => dialog.close()); });
window.addEventListener('pageshow', event => { if (event.persisted) login('页面已恢复，请重新验证管理身份。'); });
login();
