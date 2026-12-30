/* FBI-WAF 控制台 —— 演示数据
 * 说明：全部为静态样本，数值取自真实运行环境的公开采样（站点名/域名/规则形态/阈值），
 * 用于评审交互与信息架构；页面在「演示状态 = 空数据」时会真实渲染空态，不会回落到这些样本。
 */
(function (w) {
  'use strict';

  const pad = n => (n < 10 ? '0' + n : '' + n);
  const ts = (h, m, s) => '2026-12-14 ' + pad(h) + ':' + pad(m) + ':' + pad(s);

  /* 近 24 小时，每点 = 1 小时 */
  const hours = [];
  for (let i = 23; i >= 0; i--) {
    const d = new Date(2026, 11, 14, 23 - i, 0, 0);
    hours.push(pad(d.getHours()) + ':00');
  }

  const qpsSeries = [1, 1, 1, 0, 0, 1, 2, 6, 14, 22, 31, 38, 44, 47, 52, 58, 63, 71, 78, 66, 54, 38, 22, 9];
  const blockSeries = [0, 0, 0, 0, 0, 1, 2, 5, 11, 17, 24, 30, 36, 41, 47, 52, 58, 64, 70, 58, 47, 33, 18, 7];

  /* 审计日志 / 检测日志：确定性生成，避免每次刷新跳变 */
  const urls = ['/', '/wp-login.php', '/xmlrpc.php', '/api/pulse', '/wp-cron.php', '/.env', '/admin/', '/phpmyadmin/',
    '/index.php?id=1%27', '/search?q=%3Cscript%3E', '/upload', '/console/login', '/actuator/env', '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php'];
  const rules = [
    { id: '942100', name: 'SQL 注入检测', action: '拦截' },
    { id: '941100', name: 'XSS 检测', action: '拦截' },
    { id: '930100', name: '路径穿越检测', action: '拦截' },
    { id: '932100', name: '命令注入检测', action: '拦截' },
    { id: '944100', name: '扫描器识别', action: '拦截' },
    { id: '70001', name: '恶意 IP 情报组', action: '拦截' },
    { id: '70002', name: '搜索引擎白名单', action: '放行' },
    { id: '75001', name: '频率限制 · 基础访问', action: '人机验证' },
    { id: '75002', name: '频率限制 · 基础攻击', action: '封禁' },
    { id: '913100', name: '畸形 HTTP 协议', action: '拦截' }
  ];
  const siteNames = ['NovaProtect', 'fbi.plus 主站', 'waf.fbi.plus', 'app.fbi.plus'];
  const siteHosts = ['nova.fbi.plus', 'fbi.plus', 'waf.fbi.plus', 'app.fbi.plus'];
  const ips = ['77.216.242.230', '180.153.196.236', '185.191.171.2', '85.208.96.203', '173.252.70.46',
    '152.32.187.17', '45.148.10.32', '36.255.223.140', '13.230.128.202', '57.181.26.138',
    '112.45.174.146', '84.54.3.52', '106.8.138.185', '159.148.58.10', '43.98.112.179'];
  const regions = ['美国', '瑞典', '香港', '日本', '新加坡', '河北 - 张家口', '四川 - 自贡', '荷兰', '拉脱维亚', '爱尔兰'];

  function seeded(i, n) { return (i * 7919 + 104729) % n; }

  const audit = [];
  for (let i = 0; i < 64; i++) {
    const r = rules[seeded(i, rules.length)];
    const si = seeded(i + 3, 4);
    const hh = 23 - (i % 12);
    audit.push({
      id: i + 1,
      time: ts(hh, (i * 17) % 60, (i * 29) % 60),
      site: siteHosts[si],
      siteName: siteNames[si],
      ip: ips[i % ips.length],
      region: regions[i % regions.length],
      method: i % 5 === 0 ? 'POST' : 'GET',
      uri: urls[(i * 3) % urls.length],
      rule: r.id + ' · ' + r.name,
      ruleId: r.id,
      action: r.action
    });
  }

  const denyEvents = [];
  for (let i = 0; i < 24; i++) {
    denyEvents.push({
      ip: ips[i % ips.length],
      region: regions[i % regions.length],
      site: siteHosts[i % 4],
      hits: (i % 5 === 0) ? 12 + (i % 7) : 1,
      duration: (i % 3) * 10 + ' 分钟',
      startAt: ts(22 - (i % 8), (i * 13) % 60, (i * 7) % 60),
      action: i % 4 === 0 ? '封禁 30 分钟' : '仅记录'
    });
  }

  const denyLogs = [];
  for (let i = 0; i < 30; i++) {
    const r = rules[seeded(i + 11, rules.length)];
    denyLogs.push({
      time: ts(22 - (i % 6), (i * 11) % 60, (i * 23) % 60),
      ip: ips[(i + 2) % ips.length],
      region: regions[(i + 5) % regions.length],
      site: siteHosts[(i + 1) % 4],
      uri: urls[(i * 5) % urls.length],
      rule: r.name,
      action: r.action,
      list: i % 3 === 0 ? '黑名单 · 恶意 IP 情报组' : (i % 7 === 0 ? '白名单 · 搜索引擎爬虫' : '内置规则')
    });
  }

  const ccEvents = [];
  for (let i = 0; i < 16; i++) {
    const kind = i % 3;
    ccEvents.push({
      ip: ips[(i * 3) % ips.length],
      region: regions[(i * 2) % regions.length],
      site: siteHosts[i % 4],
      reason: kind === 0 ? '10 秒内访问了 100 次，命中基础访问限制'
        : kind === 1 ? '60 秒内触发攻击拦截 100 次，命中基础攻击限制'
          : '60 秒内触发 403/404 错误 50 次，命中基础错误限制',
      action: kind === 0 ? '强制人机验证 60 分钟' : '封禁 30 分钟',
      hits: [370, 0, 65, 381, 268, 485][i % 6],
      at: ts(16 - (i % 10), (i * 7) % 60, (i * 19) % 60),
      unbanned: true
    });
  }

  const captchaEvents = [];
  for (let i = 0; i < 14; i++) {
    captchaEvents.push({
      ip: ips[(i + 4) % ips.length],
      region: regions[(i + 1) % regions.length],
      site: siteHosts[i % 4],
      trigger: [305, 58, 331, 1, 12, 4][i % 6],
      pass: [0, 0, 0, 1, 9, 4][i % 6],
      duration: (i % 2) + ' 分钟',
      at: ts(16 - (i % 9), (i * 9) % 60, (i * 13) % 60)
    });
  }

  const authLogs = [
    { user: 'sudfiona', site: 'app.fbi.plus', method: '账号密码', result: '成功', ip: '112.45.174.146', region: '四川 - 自贡', at: '2026-12-11 00:09:06' },
    { user: 'sudfiona', site: 'app.fbi.plus', method: '账号密码', result: '成功', ip: '54.238.230.242', region: '日本', at: '2026-12-09 00:14:30' },
    { user: 'sudfiona', site: 'app.fbi.plus', method: '账号密码', result: '成功', ip: '54.238.230.242', region: '日本', at: '2026-12-08 12:32:43' },
    { user: 'sudfiona', site: 'app.fbi.plus', method: '账号密码', result: '成功', ip: '13.213.36.11', region: '新加坡', at: '2026-12-06 19:58:13' },
    { user: 'sudfiona', site: 'app.fbi.plus', method: '账号密码', result: '成功', ip: '112.45.174.146', region: '四川 - 自贡', at: '2026-12-06 07:52:51' },
    { user: 'admin', site: 'app.fbi.plus', method: '账号密码', result: '失败', ip: '112.45.174.146', region: '四川 - 自贡', at: '2026-12-06 02:06:27' },
    { user: 'sudfiona', site: 'fbi.plus', method: '账号密码', result: '成功', ip: '112.45.173.229', region: '四川 - 自贡', at: '2026-12-02 21:53:55' },
    { user: 'sudfiona', site: 'app.fbi.plus', method: '统一认证', result: '成功', ip: '57.180.253.250', region: '日本', at: '2026-12-03 00:35:53' }
  ];

  const syslogs = [];
  const sysActs = [
    '用户登录', '编辑了 防护配置 的 通用配置 的 搜索引擎 IP 组', '编辑了 防护配置 的 JA4 指纹库',
    '编辑了 通用配置 的 IP 情报共享计划', '更新了 规则订阅 · IP 威胁情报 Pro', '保存了 攻击防护 模块模式（全局）',
    '回滚了 规则订阅 到 v2026.12.08', '新增了 站点 nova.fbi.plus', '删除了 黑名单规则 #7',
    '修改了 控制台登录安全设置', '导出审计日志 CSV（4860 条）'
  ];
  for (let i = 0; i < 26; i++) {
    syslogs.push({
      user: 'sudfiona',
      act: sysActs[i % sysActs.length],
      ip: ['57.180.253.250', '172.22.134.1', '57.181.26.138'][i % 3],
      at: ts(22 - (i % 14), (i * 13) % 60, (i * 31) % 60)
    });
  }

  w.DB_DATA = {
    meta: {
      product: 'FBI-WAF',
      edition: '企业版',
      version: '1.0.0',
      build: '2026.12.14',
      expireDays: 26680,
      machine: '4D86FEDA2FF7E61E2D9A0C26EF658852',
      channel: '正式版本'
    },

    sites: [
      { id: 1, name: 'NovaProtect', host: 'nova.fbi.plus', ports: '443/HTTPS · 80', upstream: 'https://127.0.0.1:3000', upstreamRaw: 'https://127.0.0.1:3000', mode: '防护', todayReq: 42000, todayBlock: 386, cc: true, bot: true, auth: false, attack: '跟随全局', cert: 'nova.fbi.plus', tls: 'TLS 1.3', created: '2026-11-02 10:14:22', route: '按 Host + 路径前缀', tamper: false },
      { id: 2, name: 'fbi.plus 主站', host: 'fbi.plus', ports: '443/HTTPS · 80', upstream: 'https://84.54.3.52', upstreamRaw: 'https://84.54.3.52', mode: '防护', todayReq: 1700, todayBlock: 84, cc: true, bot: false, auth: true, attack: '使用自定义配置', cert: 'fbi.plus', tls: 'TLS 1.2 + 1.3', created: '2026-10-18 22:03:41', route: '按 Host', tamper: true },
      { id: 3, name: 'waf.fbi.plus', host: 'waf.fbi.plus', ports: '443/HTTPS · 80', upstream: 'http://127.0.0.1:8080', upstreamRaw: 'http://127.0.0.1:8080', mode: '防护', todayReq: 126, todayBlock: 1, cc: true, bot: false, auth: true, attack: '跟随全局', cert: 'waf.fbi.plus', tls: 'TLS 1.3', created: '2026-09-30 08:22:10', route: '按 Host', tamper: false },
      { id: 4, name: 'app.fbi.plus', host: 'app.fbi.plus', ports: '80443/HTTPS', upstream: 'http://127.0.0.1:9000', upstreamRaw: 'http://127.0.0.1:9000', mode: '仅观察', todayReq: 47, todayBlock: 0, cc: false, bot: true, auth: true, attack: '使用自定义配置', cert: 'app.fbi.plus', tls: 'TLS 1.3', created: '2026-12-01 16:41:03', route: '按 Host + 路径前缀', tamper: false }
    ],

    stats: {
      traffic: {
        kpi: { req: 47700, pv: 45200, uv: 151, ip: 358, block: 477, attackIp: 66, e4xx: 338, r4xx: 0.71, b4xx: 476, br4xx: 1, e5xx: 1600, r5xx: 3.34 },
        hours: hours,
        qps: qpsSeries,
        block: blockSeries,
        peakQps: '3.5k',
        peakBlock: '372',
        software: [{ k: 'Unknown', v: 44700 }, { k: 'WordPress', v: 1400 }, { k: 'iOS', v: 445 }, { k: 'Windows', v: 426 }, { k: 'Android', v: 375 }],
        browser: [{ k: 'Chrome', v: 245 }, { k: 'Edge', v: 244 }, { k: 'Mobile Safari', v: 180 }, { k: 'Firefox', v: 66 }],
        os: [{ k: 'Windows', v: 426 }, { k: 'iOS', v: 445 }, { k: 'Android', v: 375 }, { k: 'macOS', v: 61 }],
        statuses: [{ code: '200', v: 45200 }, { code: '502', v: 1600 }, { code: '429', v: 370 }, { code: '404', v: 271 }, { code: '403', v: 64 }, { code: '304', v: 38 }, { code: '301', v: 18 }],
        domains: [{ k: 'nova.fbi.plus', v: 45200 }, { k: 'fbi.plus', v: 1800 }, { k: 'waf.fbi.plus', v: 162 }, { k: 'app.fbi.plus', v: 50 }],
        pages: [{ k: 'https://nova.fbi.plus/', v: 44700 }, { k: 'https://fbi.plus/wp-cron.php', v: 1400 }, { k: 'https://fbi.plus/', v: 97 }, { k: 'https://waf.fbi.plus/api/pulse', v: 70 }, { k: 'https://fbi.plus/xmlrpc.php', v: 58 }],
        referers: [{ k: 'https://www.google.com/', v: 8 }, { k: 'https://wordpress.org/', v: 7 }, { k: 'https://cn.bing.com/', v: 6 }, { k: 'https://www.facebook.com/', v: 6 }],
        regions: [{ k: '日本', v: 15100 }, { k: '中国', v: 15100 }, { k: '新加坡', v: 13500 }, { k: '美国', v: 2700 }, { k: '英国', v: 34 }, { k: '瑞士', v: 17 }, { k: '德国', v: 14 }]
      },
      threat: {
        types: [
          { k: '恶意 IP 情报命中', v: 3100, tone: 'err' },
          { k: '扫描器识别', v: 1200, tone: 'warn' },
          { k: 'SQL 注入', v: 412, tone: 'err' },
          { k: '频率限制', v: 370, tone: 'info' },
          { k: 'XSS', v: 268, tone: 'err' },
          { k: '人机验证挑战', v: 254, tone: 'info' },
          { k: '命令注入', v: 133, tone: 'err' },
          { k: '文件上传', v: 88, tone: 'warn' },
          { k: '反序列化', v: 41, tone: 'warn' },
          { k: '畸形 HTTP 协议', v: 26, tone: 'warn' }
        ],
        trend: qpsSeries.map((v, i) => Math.round(v * 0.9 + blockSeries[i] * 1.4)),
        ja4: { name: '雷池加强恶意 JA4 指纹情报', count: 155, updated: '2026-12-14 18:10:08' }
      },
      reports: [
        { id: 'rp-1214', title: '日报 · 2026-12-14', range: '2026-12-14 00:00 ~ 23:59', req: '47.7k', block: 477, attacks: 5860, sites: 4, created: '2026-12-14 22:00:00', status: '已生成' },
        { id: 'rp-1208', title: '周报 · 2026-12-08 ~ 12-14', range: '2026-12-08 ~ 2026-12-14', req: '312.4k', block: 3182, attacks: 41200, sites: 4, created: '2026-12-14 00:10:00', status: '已生成' },
        { id: 'rp-1130', title: '月报 · 2026-11', range: '2026-11-01 ~ 2026-11-30', req: '1.28M', block: 12940, attacks: 168400, sites: 3, created: '2026-12-01 00:20:00', status: '已生成' }
      ]
    },

    deny: {
      events: denyEvents,
      eventsTotal: 1952,
      logs: denyLogs,
      logsTotal: 5860,
      rules: {
        white: [
          { order: 2, id: '2', state: '启用', type: '白名单', name: '搜索引擎爬虫白名单', detail: '源 IP 属于 IP 组「搜索引擎爬虫 IP」', hit: 27, by: '内置', updated: '2026-12-01 22:27:44' }
        ],
        black: [
          { order: 3, id: '3', state: '启用', type: '黑名单', name: '恶意 IP 情报组拦截', detail: '源 IP 属于 IP 组「长亭社区恶意 IP 情报 Pro」（571,393 条）', hit: 3100, by: '内置', updated: '2026-12-14 22:36:59' },
          { order: 7, id: '7', state: '停用', type: '黑名单', name: '境外高危网段（临时）', detail: '源 IP 属于 8.219.0.0/16', hit: 0, by: 'sudfiona', updated: '2026-12-09 11:02:18' },
          { order: 9, id: '9', state: '启用', type: '黑名单', name: '漏洞扫描器 UA', detail: 'Header「User-Agent」匹配 ^(sqlmap|nuclei|nikto|masscan)（忽略大小写）', hit: 214, by: 'sudfiona', updated: '2026-12-10 20:41:07' }
        ]
      }
    },

    defense: {
      mode: 'block',
      modules: [
        { id: 'sqli', name: 'SQL 注入', desc: '联合查询、报错注入、堆叠查询、盲注时序特征', threshold: 3, on: true },
        { id: 'xss', name: 'XSS 跨站脚本', desc: '反射/存储/DOM 型载荷与事件处理器注入', threshold: 4, on: true },
        { id: 'rce', name: 'RCE 命令执行', desc: '系统命令拼接、反引号、$() 与常见编码绕过', threshold: 2, on: true },
        { id: 'upload', name: '文件上传', desc: '双扩展名、可变幻内容类型、路径穿越文件名', threshold: 5, on: true },
        { id: 'deser', name: '反序列化', desc: 'Java/PHP/.NET 原生序列化特征与常见 gadget 前缀', threshold: 6, on: true },
        { id: 'xxe', name: 'XXE 外部实体', desc: 'DOCTYPE 外部实体、参数实体与 OOB 回调特征', threshold: 3, on: true }
      ],
      rules: {
        semantic: true,
        audit_only: false,
        paranoia: 2,
        inbound_threshold: 5,
        outbound_threshold: 4,
        body_limit: 1048576
      }
    },

    cc: {
      rules: [
        { id: 'basic-access', group: '高频访问限制', name: '基础访问限制', desc: '某 IP 在 10 秒内请求达到 100 次，60 分钟内再次访问需要进行人机验证', window: 10, windowUnit: '秒', threshold: 100, action: '强制人机验证', actionValue: '人机验证', duration: 60, durationUnit: '分钟', enabled: true },
        { id: 'basic-attack', group: '高频攻击限制', name: '基础攻击限制', desc: '某 IP 在 60 秒内触发攻击拦截次数达到 100 次，自动封禁此 IP 30 分钟', window: 60, windowUnit: '秒', threshold: 100, action: '封禁', actionValue: '封禁', duration: 30, durationUnit: '分钟', enabled: true },
        { id: 'basic-error', group: '高频错误限制', name: '基础错误限制', desc: '某 IP 在 60 秒内触发 403、404 错误达到 50 次，自动封禁此 IP 30 分钟', window: 60, windowUnit: '秒', threshold: 50, action: '封禁', actionValue: '封禁', duration: 30, durationUnit: '分钟', enabled: true }
      ],
      custom: [
        { id: 'c-1', name: '登录接口 · 严格限速', match: 'URI 前缀 /api/login', window: 60, threshold: 10, action: '封禁', duration: 10, enabled: true },
        { id: 'c-2', name: '图片资源 · 放宽', match: 'URI 后缀 .png/.jpg', window: 60, threshold: 600, action: '仅观察', duration: 0, enabled: true }
      ],
      events: ccEvents,
      eventsTotal: 268,
      waitingRoom: { enabled: false, threshold: 500, activeTimeout: 1800, queueTimeout: 120 }
    },

    captcha: {
      stats: { trigger: 69354, pass: 48211, method: '滑动验证（云端）', avgMs: 1240 },
      events: captchaEvents,
      eventsTotal: 69354,
      config: { mode: 'cloud', method: 'slide', challengeTime: 60, bindSession: true, failLock: 5 }
    },

    auth: {
      users: [{ name: 'sudfiona', apps: 1, third: '-', mfa: '关闭', last: '2026-12-11 00:09:06' }],
      logs: authLogs,
      logsTotal: 19,
      sso: [
        { type: 'OIDC', state: '未启用', issuer: '', clientId: '' },
        { type: 'LDAP', state: '未启用', addr: '', baseDn: '' },
        { type: 'SAML 2.0', state: '未启用', entityId: '', ssoUrl: '' }
      ],
      loginCfg: { title: '受保护的应用', logo: '', protocols: ['账号密码'], allowRemember: true, sessionTTL: 24 }
    },

    system: {
      ipGroups: [
        { name: '雷池加强恶意 IP 情报', sample: '65.111.28.245', count: 5000, updated: '2026-12-14 18:10:46', source: '订阅' },
        { name: '搜索引擎爬虫 IP', sample: '180.153.232.0/24', count: 309, updated: '2026-12-14 18:10:36', source: '订阅' },
        { name: '长亭社区恶意 IP 情报 Pro', sample: '1.0.156.54', count: 571393, updated: '2026-12-14 22:36:59', source: '订阅' },
        { name: '本地自建恶意 IP 情报', sample: '1.0.156.54', count: 571393, updated: '2026-12-14 22:36:59', source: '本地' }
      ],
      ja4: [{ name: '雷池加强恶意 JA4 指纹情报', count: 155, updated: '2026-12-14 18:10:08', source: '订阅' }],
      certs: [
        { id: 4, type: '申请免费证书', domains: 'app.fbi.plus', issuer: 'YR2', expire: '2027-03-02', used: 'app.fbi.plus' },
        { id: 3, type: '上传已有证书', domains: 'waf.fbi.plus', issuer: 'YR1', expire: '2027-03-01', used: 'waf.fbi.plus' },
        { id: 2, type: '上传已有证书', domains: 'nova.fbi.plus', issuer: 'LiteSSL RSA CA 2025', expire: '2027-01-12', used: 'nova.fbi.plus' },
        { id: 1, type: '上传已有证书', domains: 'fbi.plus，www.fbi.plus', issuer: 'Nya Labs CA', expire: '2027-02-08', used: 'fbi.plus' }
      ],
      intercept: {
        text: '您的请求被 FBI-WAF 拦截',
        colors: { challenge: '#1f6feb', block: '#c0392b' },
        pages: [
          { code: '403', name: '攻击检测与黑名单', custom: false, note: '默认模板' },
          { code: '429', name: '频率限制', custom: false, note: '默认模板' },
          { code: '404', name: '应用不存在', custom: false, note: '默认模板' },
          { code: '502', name: '网关错误', custom: false, note: '默认模板' },
          { code: '466', name: '应用维护', custom: true, note: '已自定义 · 2026-12-10' },
          { code: '504', name: '网关超时', custom: false, note: '默认模板' },
          { code: '404 ', name: '页面不存在', custom: false, note: '默认模板' },
          { code: '467', name: '身份认证', custom: false, note: '默认模板' },
          { code: '468', name: '人机验证', custom: false, note: '默认模板' },
          { code: '465', name: '等候室', custom: false, note: '默认模板' }
        ]
      },
      perf: { mode: '最大性能模式', options: ['最大性能模式', '标准模式', '低资源模式'] },
      dns: { addr: '' },
      retention: { protect: '不清理', stats: '30 天', report: '180 天', options: ['不清理', '1 天', '3 天', '7 天', '15 天', '30 天', '180 天'] },
      sync: { role: '未启动', nodes: 1 },
      notify: { channels: ['钉钉', '飞书', '企业微信'], webhook: '', proxy: '' },
      syslog: { addr: '', port: '' },
      intel: { shareIp: true, shareFingerprint: true, shareIntel: true, sources: 31, selfCount: 571393 }
    },

    console: {
      users: [{ name: 'sudfiona', role: '超级管理', mfa: '关闭', last: '2026-12-14 22:37:04' }],
      apiToken: 'IAdfmu**************************',
      loginSec: { complexity: ['数字', '大写字母', '小写字母'], minLen: 8, pwdTTL: '永久有效', sessionTTL: 24, failLimit: 5, lockMin: 30, allowList: ['0.0.0.0/0'] },
      brand: { appName: 'FBI-WAF 控制台', support: '全局隐藏' },
      beta: false,
      logs: syslogs,
      logsTotal: 514
    },

    feeds: [
      {
        id: 'rule-semantic', name: '语义规则集 · 官方', kind: '规则集', version: 'v2026.12.14', items: 5712,
        updated: '2026-12-14 19:02:10', auto: true, url: 'https://rules.fbi-waf.io/semantic/manifest.json',
        sha: '9f2b41ce', signed: true, history: ['v2026.12.14', 'v2026.12.08', 'v2026.11.30', 'v2026.11.22']
      },
      {
        id: 'intel-ip', name: 'IP 威胁情报 · 长亭社区 Pro', kind: '情报', version: 'v2026.12.14', items: 571393,
        updated: '2026-12-14 22:36:59', auto: true, url: 'https://intel.fbi-waf.io/ip/manifest.json',
        sha: '3d8a7f02', signed: true, history: ['v2026.12.14', 'v2026.12.13', 'v2026.12.12']
      },
      {
        id: 'intel-ja4', name: 'JA4 恶意指纹情报', kind: '情报', version: 'v2026.12.14', items: 155,
        updated: '2026-12-14 18:10:08', auto: true, url: 'https://intel.fbi-waf.io/ja4/manifest.json',
        sha: 'b1c9e63a', signed: true, history: ['v2026.12.14', 'v2026.12.07']
      },
      {
        id: 'crawler', name: '搜索引擎爬虫 IP 白名单', kind: '白名单', version: 'v2026.12.14', items: 309,
        updated: '2026-12-14 18:10:36', auto: true, url: 'https://rules.fbi-waf.io/crawler/manifest.json',
        sha: '77e1d0aa', signed: true, history: ['v2026.12.14', 'v2026.12.01']
      },
      {
        id: 'private-pack', name: '私有规则包 · 内部分发', kind: '规则集', version: 'v1.0.3', items: 42,
        updated: '2026-12-11 09:30:00', auto: false, url: 'https://ops.fbi.plus/waf/rules/manifest.json',
        sha: 'c0ffee12', signed: false, history: ['v1.0.3', 'v1.0.2', 'v1.0.1']
      }
    ],

    audit: audit,
    auditTotal: 64
  };
})(window);
