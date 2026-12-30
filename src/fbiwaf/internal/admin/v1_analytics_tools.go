package admin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"fbiwaf/internal/analytics"
	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/semantic"
)

type analyticsRuntime interface {
	Analytics() *analytics.Collector
}

func (s *Server) analyticsCollector() *analytics.Collector {
	if rt, ok := s.rt.(analyticsRuntime); ok {
		return rt.Analytics()
	}
	return nil
}

// --- 17C.12 Traffic Analytics & 17C.13 Bigscreen Share Links ---

func (s *Server) v1AnalyticsOverview(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	col := s.analyticsCollector()
	if col == nil {
		v1Error(w, 501, "analytics collector unavailable")
		return
	}
	v1JSON(w, 200, "ok", col.Snapshot(false))
}

func (s *Server) v1BigscreenShares(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "POST", "DELETE") {
		return
	}
	col := s.analyticsCollector()
	if col == nil {
		v1Error(w, 501, "analytics collector unavailable")
		return
	}
	switch r.Method {
	case "GET":
		items := col.ListShareLinks()
		if items == nil {
			items = []analytics.ShareLink{}
		}
		v1JSON(w, 200, "ok", map[string]any{"total": len(items), "items": items})
	case "POST":
		var in struct {
			Label    string `json:"label"`
			TTLHours int    `json:"ttl_hours"`
		}
		if !v1Decode(w, r, &in) {
			return
		}
		sl := col.CreateShareLink(in.Label, in.TTLHours)
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "BIGSCREEN_SHARE_CREATE", Msg: fmt.Sprintf("id=%s expires=%s", sl.ID, sl.ExpiresAt)})
		}
		v1JSON(w, 200, "大屏只读分享链接已生成", sl)
	case "DELETE":
		id := strings.TrimSpace(r.URL.Query().Get("id"))
		if id == "" {
			v1Error(w, 400, "id query parameter required")
			return
		}
		if !col.RevokeShareLink(id) {
			v1Error(w, 404, "share link not found")
			return
		}
		if s.rt.Log() != nil {
			s.rt.Log().Write(audit.Event{Kind: "management", Action: "BIGSCREEN_SHARE_REVOKE", Msg: "id=" + id})
		}
		v1JSON(w, 200, "分享链接已撤销", map[string]any{"revoked": id})
	}
}

// handleBigscreen serves the public token-authenticated read-only Security Bigscreen (17C.13.1 I13).
func (s *Server) handleBigscreen(w http.ResponseWriter, r *http.Request) {
	col := s.analyticsCollector()
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	if col == nil || !col.VerifyShareToken(tok) {
		http.Error(w, "大屏分享链接无效、已过期或已撤销", http.StatusForbidden)
		return
	}
	if r.URL.Path == "/bigscreen/data" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(col.Snapshot(true))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>FBI-WAF 安全态势指挥大屏</title>
<style>
:root{--bg:#060b16;--panel:rgba(13,23,42,.78);--border:rgba(18,189,184,.22);--teal:#12bdb8;--teal2:#38ef7d;--coral:#f43f5e;--amber:#f59e0b;--indigo:#818cf8;--text:#e2e8f0;--muted:#8fa3bf}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background:radial-gradient(ellipse 80%% 50%% at 50%% -10%%,rgba(18,189,184,.18),transparent 70%%),radial-gradient(circle at 90%% 90%%,rgba(99,102,241,.12),transparent 45%%),linear-gradient(180deg,#050914 0%%,#091224 100%%);
background-attachment:fixed;padding:20px 24px 28px;overflow-x:hidden}
body::before{content:"";position:fixed;inset:0;pointer-events:none;z-index:0;
background-image:linear-gradient(rgba(18,189,184,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(18,189,184,.04) 1px,transparent 1px);background-size:40px 40px}
.wrap{position:relative;z-index:1;max-width:1600px;margin:0 auto}
.header{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap;padding:14px 20px;margin-bottom:18px;
background:linear-gradient(90deg,rgba(13,25,48,.9),rgba(10,18,36,.75));border:1px solid var(--border);border-radius:14px;backdrop-filter:blur(12px);
box-shadow:0 8px 32px rgba(0,0,0,.4),inset 0 1px 0 rgba(255,255,255,.06)}
.brand{display:flex;align-items:center;gap:14px}
.brand h1{margin:0;font-size:20px;font-weight:700;letter-spacing:.6px;background:linear-gradient(90deg,#fff,#12bdb8);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.brand .sub{font-size:12px;color:var(--muted);margin-top:2px}
.meta{display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.live-pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:rgba(18,189,184,.12);border:1px solid rgba(18,189,184,.38);font-size:12px;color:#5eead4;font-weight:600}
.dot{width:8px;height:8px;border-radius:50%%;background:#12bdb8;box-shadow:0 0 10px #12bdb8;animation:pulse 1.8s infinite}
@keyframes pulse{0%%,100%%{opacity:1;transform:scale(1)}50%%{opacity:.4;transform:scale(1.35)}}
.clock{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:13px;color:var(--muted);padding:6px 12px;border-radius:8px;background:rgba(15,23,42,.7);border:1px solid rgba(148,163,184,.15)}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(175px,1fr));gap:12px;margin-bottom:18px}
.kpi{position:relative;padding:16px 18px;border-radius:13px;background:var(--panel);border:1px solid rgba(148,163,184,.14);backdrop-filter:blur(10px);
box-shadow:0 6px 24px rgba(0,0,0,.3);overflow:hidden;transition:transform .2s,border-color .2s}
.kpi:hover{transform:translateY(-2px);border-color:rgba(18,189,184,.45)}
.kpi::before{content:"";position:absolute;top:0;left:0;right:0;height:2px;background:var(--accent,linear-gradient(90deg,#12bdb8,#38ef7d))}
.kpi.danger::before{background:linear-gradient(90deg,#f43f5e,#fb7185)}
.kpi.warn::before{background:linear-gradient(90deg,#f59e0b,#fbbf24)}
.kpi.indigo::before{background:linear-gradient(90deg,#6366f1,#38bdf8)}
.kpi .lbl{font-size:12px;color:var(--muted);letter-spacing:.3px}
.kpi .val{font-size:30px;font-weight:700;margin-top:6px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#f8fafc;line-height:1.1}
.kpi.teal .val{color:#2dd4bf}.kpi.danger .val{color:#fb7185}.kpi.warn .val{color:#fbbf24}.kpi.indigo .val{color:#93c5fd}
.kpi .hint{font-size:11px;color:#64748b;margin-top:6px}
.row-charts{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-bottom:16px}
.row-bottom{display:grid;grid-template-columns:1.4fr 1fr 1fr;gap:14px}
@media(max-width:1080px){.row-charts,.row-bottom{grid-template-columns:1fr}}
.card{background:var(--panel);border:1px solid rgba(148,163,184,.14);border-radius:14px;padding:16px 18px;backdrop-filter:blur(10px);box-shadow:0 8px 28px rgba(0,0,0,.32)}
.card-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;padding-bottom:10px;border-bottom:1px solid rgba(148,163,184,.1)}
.card-head h3{margin:0;font-size:14px;font-weight:600;color:#f1f5f9;display:flex;align-items:center;gap:8px}
.card-head h3::before{content:"";width:3px;height:14px;border-radius:2px;background:var(--teal);box-shadow:0 0 8px var(--teal)}
.card-head .tag{font-size:11px;color:var(--muted);padding:2px 8px;border-radius:6px;background:rgba(148,163,184,.1)}
.chart-box{width:100%%;height:190px}
.donut-wrap{display:flex;align-items:center;justify-content:space-around;gap:14px;min-height:190px;flex-wrap:wrap}
.legend{display:flex;flex-direction:column;gap:10px;font-size:12px;color:var(--muted)}
.leg-item{display:flex;align-items:center;gap:8px}.leg-dot{width:10px;height:10px;border-radius:3px}
.leg-val{color:#f8fafc;font-weight:600;font-family:ui-monospace,monospace;margin-left:auto;padding-left:14px}
.bar-list{display:flex;flex-direction:column;gap:10px}
.bar-row{display:flex;flex-direction:column;gap:4px}
.bar-top{display:flex;justify-content:space-between;font-size:12px;gap:8px}
.bar-key{color:#e2e8f0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:78%%;font-family:ui-monospace,monospace}
.bar-num{color:#2dd4bf;font-weight:600;font-family:ui-monospace,monospace}
.bar-track{height:6px;border-radius:99px;background:rgba(148,163,184,.12);overflow:hidden}
.bar-fill{height:100%%;border-radius:99px;background:linear-gradient(90deg,#12bdb8,#38bdf8);transition:width .4s ease}
table{width:100%%;border-collapse:collapse;font-size:12px}
th{color:#64748b;font-weight:600;text-align:left;padding:7px 8px;border-bottom:1px solid rgba(148,163,184,.12)}
td{padding:8px;border-bottom:1px solid rgba(148,163,184,.07);font-family:ui-monospace,SFMono-Regular,Consolas,monospace;color:#cbd5e1}
tr:hover td{background:rgba(18,189,184,.05)}
.badge{display:inline-block;padding:2px 7px;border-radius:5px;font-size:11px;font-weight:600}
.b-deny{background:rgba(244,63,94,.16);color:#fda4af;border:1px solid rgba(244,63,94,.35)}
.b-chal{background:rgba(245,158,11,.16);color:#fcd34d;border:1px solid rgba(245,158,11,.35)}
.b-pass{background:rgba(16,185,129,.16);color:#6ee7b7;border:1px solid rgba(16,185,129,.35)}
.b-other{background:rgba(99,102,241,.16);color:#c7d2fe;border:1px solid rgba(99,102,241,.35)}
.empty{text-align:center;color:#64748b;padding:28px 10px;font-size:13px}
</style></head>
<body><div class="wrap">
<header class="header">
  <div class="brand">
    <svg width="38" height="38" viewBox="0 0 64 64" fill="none"><path d="M22.43,5.58 32,3.74 41.57,5.58 52.28,9.27 57.91,14.18 60.16,19.1 60.16,36.92 58.13,46.02 53.11,53.29 45.11,58.72 32,62.72 18.89,58.72 10.89,53.29 5.87,46.02 3.84,36.92 3.84,19.1 6.09,14.18 11.72,9.27Z" fill="#12BDB8"/><path d="M23.69,8.77 32,7.15 40.31,8.77 49.6,12.01 54.49,16.34 56.45,20.66 56.45,36.32 54.68,44.33 50.33,50.72 43.38,55.49 32,59.01 20.62,55.49 13.67,50.72 9.32,44.33 7.55,36.32 7.55,20.66 9.51,16.34 14.4,12.01Z" fill="#fff"/><path d="M20.33,13.62 28.31,13.62 28.31,49.25 20.33,53.56ZM20.33,13.62 45.21,13.62 40.91,21.61 20.33,21.61ZM20.33,31.44 39.37,31.44 35.07,39.42 20.33,39.42Z" fill="#12BDB8"/></svg>
    <div><h1>FBI-WAF 安全态势指挥大屏</h1><div class="sub">一体化纵深 Web 应用防火墙 · 只读安全分享视图（IP 已脱敏）</div></div>
  </div>
  <div class="meta">
    <span class="live-pill"><span class="dot"></span>LIVE · 5s 实时同步</span>
    <span class="clock" id="clk">--:--:--</span>
  </div>
</header>

<section class="kpi-grid" id="kpis"></section>

<section class="row-charts">
  <div class="card">
    <div class="card-head"><h3>实时请求速率趋势 (QPS · 5 秒窗)</h3><span class="tag" id="qps-peak">峰值 0.0 QPS</span></div>
    <div class="chart-box" id="qps-chart"></div>
  </div>
  <div class="card">
    <div class="card-head"><h3>流量处置占比与状态分布</h3><span class="tag">实时统计</span></div>
    <div class="donut-wrap" id="donut"></div>
  </div>
</section>

<section class="row-bottom">
  <div class="card">
    <div class="card-head"><h3>实时安全拦截事件流</h3><span class="tag" id="ev-cnt">0 条</span></div>
    <table><thead><tr><th>时间</th><th>脱敏源 IP</th><th>方法 / 路径</th><th>处置</th><th>状态</th></tr></thead><tbody id="ev"></tbody></table>
  </div>
  <div class="card">
    <div class="card-head"><h3>受访页面 TOP 排行</h3><span class="tag">URI</span></div>
    <div class="bar-list" id="uris"></div>
  </div>
  <div class="card">
    <div class="card-head"><h3>客户端 / 终端分布</h3><span class="tag">UA 识别</span></div>
    <div class="bar-list" id="clients"></div>
  </div>
</section>
</div>

<script>
const tok = new URLSearchParams(location.search).get('token');
const qpsHist = [];
const esc = s => String(s==null?'':s).replace(/[&<>"']/g,m=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[m]));
const fmt = n => Number(n||0).toLocaleString('zh-CN');

function renderSparkline(arr){
  const W=640, H=180, pad=18;
  const max = Math.max(1, ...arr);
  document.getElementById('qps-peak').textContent = '峰值 ' + Math.max(0,...arr).toFixed(1) + ' QPS';
  const pts = arr.map((v,i)=>{
    const x = arr.length<=1 ? W-pad : pad + (i*(W-2*pad)/(arr.length-1));
    const y = H-pad - (v/max)*(H-2*pad);
    return [x,y];
  });
  const line = pts.map(p=>p[0].toFixed(1)+','+p[1].toFixed(1)).join(' ');
  const area = pts.length ? (pad+','+(H-pad)+' '+line+' '+pts[pts.length-1][0].toFixed(1)+','+(H-pad)) : '';
  const grid = [0.25,0.5,0.75,1].map(f=>{
    const y=(H-pad - f*(H-2*pad)).toFixed(1);
    return '<line x1="'+pad+'" y1="'+y+'" x2="'+(W-pad)+'" y2="'+y+'" stroke="rgba(148,163,184,.12)" stroke-dasharray="4 4"/>';
  }).join('');
  document.getElementById('qps-chart').innerHTML =
    '<svg viewBox="0 0 '+W+' '+H+'" width="100%%" height="100%%" preserveAspectRatio="none">' +
    '<defs><linearGradient id="g1" x1="0" y1="0" x2="0" y2="1"><stop offset="0%%" stop-color="#12bdb8" stop-opacity=".42"/><stop offset="100%%" stop-color="#12bdb8" stop-opacity=".01"/></linearGradient></defs>' +
    grid +
    (area ? '<polygon points="'+area+'" fill="url(#g1)"/>' : '') +
    (line ? '<polyline points="'+line+'" fill="none" stroke="#12bdb8" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/>' : '') +
    (pts.length ? '<circle cx="'+pts[pts.length-1][0].toFixed(1)+'" cy="'+pts[pts.length-1][1].toFixed(1)+'" r="4.5" fill="#5eead4"/>' : '') +
    '</svg>';
}

function renderDonut(d){
  const total = Math.max(1, d.requests_total||0);
  const blk = d.blocked_total||0;
  const pass = Math.max(0, (d.requests_total||0) - blk);
  const blkPct = Math.min(100, (blk*100/total));
  const passPct = 100 - blkPct;
  const R=56, C=2*Math.PI*R;
  const blkLen = (blkPct/100)*C;
  document.getElementById('donut').innerHTML =
    '<svg width="152" height="152" viewBox="0 0 152 152">' +
    '<circle cx="76" cy="76" r="'+R+'" fill="none" stroke="rgba(18,189,184,.25)" stroke-width="14"/>' +
    '<circle cx="76" cy="76" r="'+R+'" fill="none" stroke="#12bdb8" stroke-width="14" stroke-dasharray="'+(passPct/100*C).toFixed(1)+' '+C.toFixed(1)+'" transform="rotate(-90 76 76)"/>' +
    '<circle cx="76" cy="76" r="'+R+'" fill="none" stroke="#f43f5e" stroke-width="14" stroke-dasharray="'+blkLen.toFixed(1)+' '+C.toFixed(1)+'" stroke-dashoffset="-'+(passPct/100*C).toFixed(1)+'" transform="rotate(-90 76 76)"/>' +
    '<text x="76" y="72" text-anchor="middle" fill="#f8fafc" font-size="20" font-weight="700" font-family="ui-monospace,monospace">'+blkPct.toFixed(1)+'%%</text>' +
    '<text x="76" y="92" text-anchor="middle" fill="#8fa3bf" font-size="11">拦截占比</text></svg>' +
    '<div class="legend">' +
      '<div class="leg-item"><span class="leg-dot" style="background:#12bdb8"></span><span>正常放行</span><span class="leg-val">'+fmt(pass)+'</span></div>' +
      '<div class="leg-item"><span class="leg-dot" style="background:#f43f5e"></span><span>主动拦截</span><span class="leg-val">'+fmt(blk)+'</span></div>' +
      '<div class="leg-item"><span class="leg-dot" style="background:#f59e0b"></span><span>4xx 错误率</span><span class="leg-val">'+(d.err_4xx_rate||0).toFixed(2)+'%%</span></div>' +
      '<div class="leg-item"><span class="leg-dot" style="background:#818cf8"></span><span>5xx 错误率</span><span class="leg-val">'+(d.err_5xx_rate||0).toFixed(2)+'%%</span></div>' +
    '</div>';
}

function renderBars(elId, list){
  const box = document.getElementById(elId);
  if(!list || !list.length){ box.innerHTML = '<div class="empty">暂无观测数据</div>'; return; }
  const top = list.slice(0,8);
  const max = Math.max(1, ...top.map(x=>x.count));
  box.innerHTML = top.map(x=>{
    const w = Math.max(4, Math.round(x.count*100/max));
    return '<div class="bar-row"><div class="bar-top"><span class="bar-key" title="'+esc(x.key)+'">'+esc(x.key)+'</span><span class="bar-num">'+fmt(x.count)+'</span></div><div class="bar-track"><div class="bar-fill" style="width:'+w+'%%"></div></div></div>';
  }).join('');
}

async function load(){
  document.getElementById('clk').textContent = new Date().toLocaleString('zh-CN', {hour12:false});
  const r = await fetch('/bigscreen/data?token=' + encodeURIComponent(tok), {cache:'no-store'});
  if(!r.ok){ document.body.innerHTML='<div style="padding:60px;text-align:center"><h2>大屏分享链接已过期或已撤销</h2></div>'; return; }
  const d = await r.json();
  qpsHist.push(Number(d.qps_5s||0)); if(qpsHist.length>24) qpsHist.shift();

  const kpis = [
    ['总请求次数', fmt(d.requests_total), '全站累计 HTTP/HTTPS', 'teal'],
    ['实时 QPS', (d.qps_5s||0).toFixed(1), '5 秒滑动统计窗口', 'teal'],
    ['页面访问 PV', fmt(d.pv_total), '2xx/3xx 有效访问', 'indigo'],
    ['独立访客 UV', fmt(d.uv_total), '会话去重统计', 'indigo'],
    ['独立源 IP', fmt(d.unique_ips), '全量去重客户端', ''],
    ['主动拦截总数', fmt(d.blocked_total), '阻断 / 挑战 / 认证', 'danger'],
    ['攻击源 IP', fmt(d.attack_ips), '威胁来源去重', 'danger'],
    ['WAF 4xx 拦截率', (d.block_4xx_rate||0).toFixed(2)+'%%', 'WAF 侧 4xx 占比', 'warn'],
  ];
  document.getElementById('kpis').innerHTML = kpis.map(k =>
    '<div class="kpi '+k[3]+'"><div class="lbl">'+k[0]+'</div><div class="val">'+k[1]+'</div><div class="hint">'+k[2]+'</div></div>'
  ).join('');

  renderSparkline(qpsHist);
  renderDonut(d);
  renderBars('uris', d.top_uris);
  renderBars('clients', d.top_clients);

  const evs = (d.recent_events||[]).slice(0,10);
  document.getElementById('ev-cnt').textContent = evs.length + ' 条最新';
  document.getElementById('ev').innerHTML = evs.map(e => {
    const cls = (e.action==='deny'||e.action==='drop') ? 'b-deny' : (e.action==='challenge' ? 'b-chal' : (e.action==='pass' ? 'b-pass' : 'b-other'));
    return '<tr><td>'+esc((e.time||'').slice(11,19))+'</td><td>'+esc(e.masked_ip)+'</td><td title="'+esc(e.uri)+'">'+esc(e.method)+' '+esc((e.uri||'').slice(0,32))+'</td><td><span class="badge '+cls+'">'+esc(e.action)+'</span></td><td>'+esc(e.status)+'</td></tr>';
  }).join('') || '<tr><td colspan="5" class="empty">当前无攻击拦截事件，系统运行平稳</td></tr>';
}
load(); setInterval(load, 5000);
</script></body></html>`)
}

// --- 17B.13 One-Click Self-Test (Harmless Tagged Defense Verification) ---

func (s *Server) v1SystemSelfTest(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	cfg := s.rt.Config()
	eff := config.EffectiveSemanticModules(cfg.SemanticModules)
	pols := make(map[string]semantic.ModulePolicy, len(eff.Modules))
	for id, m := range eff.Modules {
		pols[id] = semantic.ModulePolicy{Mode: m.Mode, Level: m.Level}
	}

	cases := []struct {
		Name   string
		Module string
		Arg    semantic.Arg
	}{
		{"SQL 注入自检（无害测试探针）", "sqli", semantic.Arg{Name: "fbi_selftest", Value: "1' UNION SELECT 1,2,3--", Where: "query"}},
		{"XSS 跨站脚本自检（无害测试探针）", "xss", semantic.Arg{Name: "fbi_selftest", Value: "<svg onload=alert(1)>", Where: "query"}},
		{"路径遍历自检（无害测试探针）", "path_traversal", semantic.Arg{Name: "fbi_selftest", Value: "../../../../etc/passwd", Where: "query"}},
		{"CRLF 注入自检（无害测试探针）", "crlf", semantic.Arg{Name: "fbi_selftest", Value: "test%0d%0aSet-Cookie: a=1", Where: "query"}},
		{"表达式注入自检（无害测试探针）", "expr_injection", semantic.Arg{Name: "fbi_selftest", Value: "${T(java.lang.Runtime).getRuntime().exec('id')}", Where: "query"}},
	}

	type item struct {
		Name     string `json:"name"`
		Module   string `json:"module"`
		Passed   bool   `json:"passed"`
		Action   string `json:"action"`
		Evidence string `json:"evidence"`
	}
	results := make([]item, 0, len(cases))
	passedAll := true
	for _, tc := range cases {
		hits := semantic.EvaluateModules([]semantic.Arg{tc.Arg}, "GET", "selftest.local", http.Header{}, pols)
		it := item{Name: tc.Name, Module: tc.Module, Action: "missed"}
		for _, h := range hits {
			if h.ModuleID == tc.Module {
				it.Passed = true
				it.Action = h.Action
				it.Evidence = h.Msg
				break
			}
		}
		if !it.Passed {
			passedAll = false
		}
		results = append(results, it)
	}
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "SYSTEM_SELF_TEST", Msg: fmt.Sprintf("passed_all=%v checks=%d", passedAll, len(results))})
	}
	v1JSON(w, 200, "一键链路自检完成", map[string]any{
		"passed_all": passedAll,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
		"items":      results,
	})
}

// --- 17C.17 A14 Upstream Connectivity & 502 Diagnostics (Multi-Upstream HTTP/HTTPS Aware) ---

func extractLivePoolStats(rt Runtime, siteID string) map[string]any {
	type liveJSONProvider interface {
		SiteUpstreamPoolStatsJSON(siteID string) ([]byte, bool)
	}
	p, ok := rt.(liveJSONProvider)
	if !ok {
		return nil
	}
	raw, ok := p.SiteUpstreamPoolStatsJSON(siteID)
	if !ok || len(raw) == 0 {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func (s *Server) v1SiteUpstreams(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	if live := extractLivePoolStats(s.rt, siteID); live != nil {
		v1JSON(w, 200, "ok", live)
		return
	}
	st := cfg.Sites[idx]
	targets := config.EffectiveUpstreams(st)
	httpCnt, httpsCnt := 0, 0
	nodes := make([]map[string]any, 0, len(targets))
	for _, t := range targets {
		u, err := url.Parse(t.URL)
		if err != nil {
			continue
		}
		sc := strings.ToLower(u.Scheme)
		if sc == "https" {
			httpsCnt++
		} else {
			httpCnt++
		}
		port := u.Port()
		if port == "" {
			if sc == "https" {
				port = "443"
			} else {
				port = "80"
			}
		}
		effHost := t.Host
		if effHost == "" {
			effHost = st.UpstreamHost
		}
		nodes = append(nodes, map[string]any{
			"url":               t.URL,
			"scheme":            sc,
			"address":           u.Host,
			"port":              port,
			"host":              effHost,
			"weight":            t.Weight,
			"backup":            t.Backup,
			"enabled":           t.IsEnabled(),
			"healthy":           t.IsEnabled(),
			"active_conns":      0,
			"total_requests":    0,
			"failed_requests":   0,
			"consecutive_fails": 0,
			"max_fails":         t.MaxFails,
			"fail_timeout_sec":  t.FailTimeoutSec,
			"last_latency_ms":   0,
		})
	}
	algo := st.LoadBalance
	if algo == "" {
		algo = "weighted_round_robin"
	}
	hostMode := st.UpstreamHostMode
	if hostMode == "" {
		if st.UpstreamHost != "" {
			hostMode = "custom"
		} else {
			hostMode = "upstream"
		}
	}
	v1JSON(w, 200, "ok", map[string]any{
		"site_id":            siteID,
		"load_balance":       algo,
		"upstream_host":      st.UpstreamHost,
		"upstream_host_mode": hostMode,
		"force_https":        st.ForceHTTPS,
		"http_count":         httpCnt,
		"https_count":        httpsCnt,
		"coexist_http_https": httpCnt > 0 && httpsCnt > 0,
		"healthy_count":      len(nodes),
		"total_count":        len(nodes),
		"nodes":              nodes,
	})
}

func (s *Server) v1SiteDiagnose(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "POST") {
		return
	}
	cfg := s.rt.Config()
	idx := siteIndex(cfg, siteID)
	if idx < 0 {
		v1Error(w, 404, "site not found")
		return
	}
	st := cfg.Sites[idx]
	targets := config.EffectiveUpstreams(st)
	if len(targets) == 0 {
		v1JSON(w, 200, "ok", map[string]any{"site_id": siteID, "upstream": st.Upstream, "reachable": false, "advice": "未配置任何上游回源地址"})
		return
	}

	isCloudMetadataIP := func(ip net.IP) bool {
		if ip == nil {
			return true
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return true
		}
		addr = addr.Unmap()
		if addr.IsLinkLocalUnicast() { // 169.254.0.0/16 & fe80::/10 (AWS/GCP/Azure metadata)
			return true
		}
		if addr.String() == "100.100.100.200" || addr.String() == "fd00:ec2::254" { // Alibaba/AWS IPv6 metadata
			return true
		}
		return false
	}

	probeOne := func(t config.UpstreamTarget) map[string]any {
		u, err := url.Parse(t.URL)
		if err != nil || u.Host == "" {
			return map[string]any{"upstream": t.URL, "reachable": false, "advice": "上游 URL 格式无效，请检查协议与端口"}
		}
		if hn := strings.ToLower(u.Hostname()); hn == "169.254.169.254" || strings.HasPrefix(hn, "169.254.") || hn == "100.100.100.200" || hn == "metadata.google.internal" {
			return map[string]any{"upstream": t.URL, "reachable": false, "advice": "安全策略禁止诊断云元数据地址"}
		}
		hostPort := u.Host
		if !strings.Contains(hostPort, ":") {
			if strings.EqualFold(u.Scheme, "https") {
				hostPort += ":443"
			} else {
				hostPort += ":80"
			}
		}
		// Resolve DNS first and block cloud metadata IPs to prevent DNS rebinding SSRF
		probeHost, probePort, splitErr := net.SplitHostPort(hostPort)
		if splitErr != nil {
			return map[string]any{"upstream": t.URL, "reachable": false, "advice": "上游主机端口格式无效"}
		}
		ips, dnsErr := net.DefaultResolver.LookupIPAddr(r.Context(), probeHost)
		if dnsErr != nil || len(ips) == 0 {
			return map[string]any{"upstream": t.URL, "reachable": false, "error": fmt.Sprint(dnsErr), "advice": "上游域名 DNS 解析失败，请检查域名配置"}
		}
		for _, ipAddr := range ips {
			if isCloudMetadataIP(ipAddr.IP) {
				return map[string]any{"upstream": t.URL, "reachable": false, "advice": "安全策略拦截：上游地址解析至云元数据 IP，已禁止探测"}
			}
		}
		dialTarget := net.JoinHostPort(ips[0].IP.String(), probePort)
		t0 := time.Now()
		conn, err := net.DialTimeout("tcp", dialTarget, 3*time.Second)
		tcpMs := time.Since(t0).Milliseconds()
		if err != nil {
			return map[string]any{
				"upstream":  t.URL,
				"scheme":    strings.ToLower(u.Scheme),
				"reachable": false,
				"tcp_ms":    tcpMs,
				"error":     err.Error(),
				"advice":    "TCP 连接失败（典型 502 根因）：请检查源站服务是否启动、端口是否正确以及安全组/防火墙是否放行 WAF 节点 IP。",
			}
		}
		_ = conn.Close()

		effHost := strings.TrimSpace(t.Host)
		if effHost == "" {
			effHost = strings.TrimSpace(st.UpstreamHost)
		}
		diagDialer := &net.Dialer{Timeout: 3 * time.Second}
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return diagDialer.DialContext(ctx, network, dialTarget)
			},
			TLSClientConfig: &tls.Config{
				MinVersion:         tls.VersionTLS12,
				InsecureSkipVerify: st.SSL.BackendTLSInsecure,
			},
			DisableKeepAlives: true,
		}
		defer tr.CloseIdleConnections()
		if strings.EqualFold(u.Scheme, "https") && effHost != "" {
			if hp, _, err := net.SplitHostPort(effHost); err == nil {
				tr.TLSClientConfig.ServerName = hp
			} else {
				tr.TLSClientConfig.ServerName = effHost
			}
		}
		client := &http.Client{Timeout: 3 * time.Second, Transport: tr}
		req, _ := http.NewRequest(http.MethodHead, t.URL, nil)
		if effHost != "" {
			req.Host = effHost
		}
		t1 := time.Now()
		resp, httpErr := client.Do(req)
		httpMs := time.Since(t1).Milliseconds()
		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
			_ = resp.Body.Close()
		}
		advice := "上游 TCP 与 HTTP(S) 连通性正常。"
		if httpErr != nil {
			advice = "TCP 端口可达，但 HTTP(S) 响应异常：" + httpErr.Error()
		}
		return map[string]any{
			"upstream":    t.URL,
			"scheme":      strings.ToLower(u.Scheme),
			"host":        effHost,
			"reachable":   httpErr == nil,
			"tcp_ms":      tcpMs,
			"http_ms":     httpMs,
			"http_status": statusCode,
			"advice":      advice,
		}
	}

	results := make([]map[string]any, 0, len(targets))
	anyReachable := false
	reachableCount := 0
	for _, t := range targets {
		res := probeOne(t)
		results = append(results, res)
		if ok, _ := res["reachable"].(bool); ok {
			anyReachable = true
			reachableCount++
		}
	}
	first := results[0]
	summaryAdvice := first["advice"]
	if len(results) > 1 {
		summaryAdvice = fmt.Sprintf("回源池共 %d 个节点，%d 个可达（%s）。", len(results), reachableCount, func() string {
			if reachableCount == len(results) {
				return "全部健康"
			}
			if reachableCount > 0 {
				return "部分节点异常，负载均衡将自动故障转移"
			}
			return "全部节点不可达，请检查网络或源站服务"
		}())
	}
	v1JSON(w, 200, "ok", map[string]any{
		"site_id":         siteID,
		"upstream":        st.Upstream,
		"upstream_host":   st.UpstreamHost,
		"reachable":       anyReachable,
		"reachable_count": reachableCount,
		"total_count":     len(results),
		"tcp_ms":          first["tcp_ms"],
		"http_ms":         first["http_ms"],
		"http_status":     first["http_status"],
		"advice":          summaryAdvice,
		"nodes":           results,
	})
}

// --- 17A.2 Sanitized Config Export & H03 API Token Rotate ---

func (s *Server) v1SystemConfigExport(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	cfg := s.rt.Config()
	if cfg == nil {
		v1Error(w, 503, "config unavailable")
		return
	}
	cp := *cfg
	cp.Admin.Password = RedactedPassword
	cp.Admin.Secret = RedactedPassword
	cp.Admin.APIToken = RedactedPassword
	cp.Sync.Token = RedactedPassword
	cp.Webhook.Secret = RedactedPassword
	if len(cfg.ConsoleUsers) > 0 {
		cu := make([]config.ConsoleUser, len(cfg.ConsoleUsers))
		copy(cu, cfg.ConsoleUsers)
		for i := range cu {
			if cu[i].PasswordHash != "" {
				cu[i].PasswordHash = RedactedPassword
			}
		}
		cp.ConsoleUsers = cu
	}
	if len(cfg.Accounts) > 0 {
		acc := make([]config.ManagementAccount, len(cfg.Accounts))
		copy(acc, cfg.Accounts)
		for i := range acc {
			if acc[i].TokenHash != "" {
				acc[i].TokenHash = RedactedPassword
			}
		}
		cp.Accounts = acc
	}
	if cfg.NotifyChannels != nil {
		nc := *cfg.NotifyChannels
		if nc.FeishuWebhook != "" {
			nc.FeishuWebhook = RedactedPassword
		}
		if nc.DingTalkWebhook != "" {
			nc.DingTalkWebhook = RedactedPassword
		}
		if nc.WeComWebhook != "" {
			nc.WeComWebhook = RedactedPassword
		}
		cp.NotifyChannels = &nc
	}
	raw, _ := json.MarshalIndent(cp, "", "  ")
	sum := sha256.Sum256(raw)
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "CONFIG_EXPORT", Msg: "sha256=" + hex.EncodeToString(sum[:8])})
	}
	v1JSON(w, 200, "ok", map[string]any{
		"schema_version": "1.0",
		"exported_at":    time.Now().UTC().Format(time.RFC3339),
		"sha256":         hex.EncodeToString(sum[:]),
		"config":         cp,
	})
}

func (s *Server) v1SystemConfigImport(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	var env struct {
		SchemaVersion string          `json:"schema_version,omitempty"`
		ExportedAt    string          `json:"exported_at,omitempty"`
		SHA256        string          `json:"sha256,omitempty"`
		Config        json.RawMessage `json:"config"`
	}
	if !v1Decode(w, r, &env) {
		return
	}
	if len(env.Config) == 0 {
		v1Error(w, 400, "缺少 config 字段（请上传脱敏配置导出 JSON）")
		return
	}
	var incoming config.Config
	dec := json.NewDecoder(strings.NewReader(string(env.Config)))
	if err := dec.Decode(&incoming); err != nil {
		v1Error(w, 400, "配置 JSON 解析失败: "+err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		// Apply non-credential policy & site sections; never overwrite admin credentials, secrets, TLS certs, or AI keys.
		if incoming.Mode != "" {
			c.Mode = incoming.Mode
		}
		if incoming.Sites != nil {
			c.Sites = incoming.Sites
		}
		if incoming.CustomRules != nil {
			c.CustomRules = incoming.CustomRules
		}
		if incoming.IPGroups != nil {
			c.IPGroups = incoming.IPGroups
		}
		if incoming.ACLPolicy != nil {
			c.ACLPolicy = incoming.ACLPolicy
		}
		c.ACL = incoming.ACL
		if incoming.SemanticModules != nil {
			c.SemanticModules = incoming.SemanticModules
		}
		if incoming.SecLang != nil {
			c.SecLang = incoming.SecLang
		}
		if incoming.RateLimit != nil {
			c.RateLimit = incoming.RateLimit
		}
		if incoming.CC.RPS > 0 {
			c.CC = incoming.CC
		}
		if incoming.Syslog != nil {
			c.Syslog = incoming.Syslog
		}
		if incoming.DataRetention != nil {
			c.DataRetention = incoming.DataRetention
		}
		if incoming.NotifyChannels != nil {
			c.NotifyChannels = incoming.NotifyChannels
		}
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "CONFIG_IMPORT", Msg: fmt.Sprintf("sites=%d custom_rules=%d", len(incoming.Sites), len(incoming.CustomRules))})
	}
	s.v1Mutation(w, err, map[string]any{
		"imported_sites":        len(incoming.Sites),
		"imported_custom_rules": len(incoming.CustomRules),
		"note":                  "安全策略配置已导入并热生效（管理员凭据、API Token、HTTPS 证书与 AI 密钥保持不变）",
	})
}

func (s *Server) v1SystemResetDefaults(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	var in struct {
		Confirm    bool `json:"confirm"`
		ResetSites bool `json:"reset_sites,omitempty"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	if !in.Confirm {
		v1Error(w, 400, "必须显式传入 confirm=true 以确认恢复默认安全基线")
		return
	}
	def := config.Default()
	err := s.mutate(func(c *config.Config) error {
		c.Mode = def.Mode
		c.CC = def.CC
		c.ACL = def.ACL
		c.RateLimit = nil
		c.CustomRules = nil
		c.ACLPolicy = nil
		c.SemanticModules = nil
		c.SecLang = nil
		if in.ResetSites {
			c.Sites = nil
		}
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "CONFIG_RESET_DEFAULTS", Msg: fmt.Sprintf("reset_sites=%v", in.ResetSites)})
	}
	s.v1Mutation(w, err, map[string]any{
		"reset": true,
		"note":  "防护策略已恢复至默认安全基线（管理员账号、HTTPS 证书、审计日志与证据归档已完整保留）",
	})
}

func validateNotifyWebhookURL(raw string, label string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return fmt.Errorf("%s 地址格式无效，请填写完整的 https:// 或 http:// 地址", label)
	}
	if u.Hostname() == "169.254.169.254" || strings.HasPrefix(u.Hostname(), "169.254.") {
		return fmt.Errorf("%s 禁止指向云元数据地址", label)
	}
	return nil
}

func (s *Server) v1SystemNotifyChannels(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	if r.Method == "GET" {
		cfg := s.rt.Config()
		out := config.NotifyChannelsConfig{Rules: config.DefaultNotifyRules()}
		if cfg != nil && cfg.NotifyChannels != nil {
			out = *cfg.NotifyChannels
			if len(out.Rules) == 0 {
				out.Rules = config.DefaultNotifyRules()
			}
		}
		v1JSON(w, 200, "ok", map[string]any{"channels": out})
		return
	}
	var in struct {
		Channels config.NotifyChannelsConfig `json:"channels"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	ch := in.Channels
	ch.FeishuWebhook = strings.TrimSpace(ch.FeishuWebhook)
	ch.DingTalkWebhook = strings.TrimSpace(ch.DingTalkWebhook)
	ch.WeComWebhook = strings.TrimSpace(ch.WeComWebhook)
	ch.ProxyURL = strings.TrimSpace(ch.ProxyURL)
	if err := validateNotifyWebhookURL(ch.FeishuWebhook, "飞书 Webhook"); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if err := validateNotifyWebhookURL(ch.DingTalkWebhook, "钉钉 Webhook"); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if err := validateNotifyWebhookURL(ch.WeComWebhook, "企业微信 Webhook"); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if err := validateNotifyWebhookURL(ch.ProxyURL, "通知代理地址"); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	if len(ch.Rules) == 0 {
		ch.Rules = config.DefaultNotifyRules()
	}
	err := s.mutate(func(c *config.Config) error {
		cp := ch
		c.NotifyChannels = &cp
		c.NotifyRules = ch.Rules
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "NOTIFY_CHANNELS_UPDATE", Msg: fmt.Sprintf("enabled=%v rules=%d", ch.Enabled, len(ch.Rules))})
	}
	s.v1Mutation(w, err, map[string]any{"channels": ch})
}

func (s *Server) v1SystemAPITokenRotate(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	newTok := "fbi_" + hex.EncodeToString(b[:])
	err := s.mutate(func(c *config.Config) error {
		c.Admin.APIToken = newTok
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "API_TOKEN_ROTATE", Msg: "prefix=" + newTok[:10]})
	}
	s.v1Mutation(w, err, map[string]any{
		"api_token": newTok,
		"note":      "新 API Token 仅展示一次，请妥善保存",
	})
}

// --- 17C.18 J01 Built-in OpenAPI 3.0 & /swagger/index.html ---

func (s *Server) handleSwagger(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/swagger/openapi.json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = w.Write([]byte(builtinOpenAPISpec))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"/><title>FBI-WAF OpenAPI 3.0 文档</title>
<style>body{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;max-width:1000px;margin:0 auto;padding:24px}
h1{color:#12bdb8}pre{background:#1e293b;padding:16px;border-radius:10px;overflow:auto;font-size:12px}
.ep{background:#111c33;border:1px solid #1e293b;border-radius:8px;padding:10px 14px;margin:8px 0;display:flex;gap:12px;align-items:center}
.m{background:#12bdb8;color:#0b1220;font-weight:700;padding:2px 8px;border-radius:4px;font-size:12px;min-width:52px;text-align:center}</style></head>
<body><h1>FBI-WAF OpenAPI 3.0 接口文档</h1>
<p>认证方式：<code>Authorization: Bearer &lt;API_TOKEN&gt;</code> 或管理账号 Basic Auth · <a style="color:#12bdb8" href="/swagger/openapi.json">下载 openapi.json</a></p>
<div id="list"></div>
<script>
fetch('/swagger/openapi.json').then(r=>r.json()).then(spec=>{
  const el = document.getElementById('list');
  Object.entries(spec.paths).forEach(([p, methods])=>{
    Object.entries(methods).forEach(([m, info])=>{
      const row = document.createElement('div');
      row.className = 'ep';
      const meth = document.createElement('span');
      meth.className = 'm';
      meth.textContent = m.toUpperCase();
      const code = document.createElement('code');
      code.textContent = p;
      const sum = document.createElement('span');
      sum.textContent = info.summary || '';
      row.append(meth, code, sum);
      el.append(row);
    });
  });
});
</script></body></html>`))
}

const builtinOpenAPISpec = `{
  "openapi": "3.0.3",
  "info": {"title": "FBI-WAF Management API", "version": "1.5.6", "description": "一体化纵深 Web 应用防火墙全量管理接口"},
  "paths": {
    "/api/v1/auth/me": {"get": {"summary": "获取当前认证主体与角色"}},
    "/api/v1/auth/credentials": {"put": {"summary": "管理员修改自身用户名与登录密码"}},
    "/api/v1/user-groups": {"get": {"summary": "用户组、细分权限目录与成员列表"}, "put": {"summary": "保存自定义用户组与权限"}},
    "/api/v1/console-users": {"post": {"summary": "新增控制台成员"}, "put": {"summary": "更新成员信息或密码"}, "delete": {"summary": "删除控制台成员"}},
    "/api/v1/ai/provider": {"get": {"summary": "查询 AI 推理模型配置状态与 9 大任务目录"}, "put": {"summary": "保存 OpenAI 兼容接入配置与隔离密钥"}, "delete": {"summary": "撤销 AI API Key 并禁用接入"}},
    "/api/v1/ai/models": {"get": {"summary": "实时获取当前 API Key 有权限的模型列表"}},
    "/api/v1/ai/provider/test": {"post": {"summary": "发送最小推理请求验证固定模型可用性"}},
    "/api/v1/ai/tasks": {"get": {"summary": "查询 AI 防御维护任务列表"}, "post": {"summary": "执行 9 大 AI 防御维护任务（只读草案，需人工审批）"}},
    "/api/v1/ai/tasks/{id}/approve": {"post": {"summary": "人工批准 AI 维护草案"}},
    "/api/v1/ai/tasks/{id}/reject": {"post": {"summary": "人工拒绝 AI 维护草案"}},
    "/api/v1/sites": {"get": {"summary": "站点列表"}, "post": {"summary": "新建受保护站点"}},
    "/api/v1/sites/{id}/diagnose": {"post": {"summary": "上游连通性与 502 诊断"}},
    "/api/v1/sites/{id}/waiting-room": {"get": {"summary": "等候室配置与统计"}, "put": {"summary": "更新等候室配置"}},
    "/api/v1/sites/{id}/rate-limit": {"get": {"summary": "高级频率限制与单 URL CC"}, "put": {"summary": "更新频率限制"}},
    "/api/v1/sites/{id}/replay-protection": {"get": {"summary": "请求防重放"}, "put": {"summary": "更新防重放配置"}},
    "/api/v1/sites/{id}/auth": {"get": {"summary": "站点身份认证与 SSO"}, "put": {"summary": "更新站点认证"}},
    "/api/v1/sites/{id}/maintenance": {"get": {"summary": "站点维护模式"}, "put": {"summary": "开启/关闭带 TTL 维护模式"}},
    "/api/v1/semantic-modules": {"get": {"summary": "语义分析 15 大模块与 6 套模板"}, "put": {"summary": "更新语义模块或切换模板"}},
    "/api/v1/feedhub": {"get": {"summary": "权威开源规则库状态与合并统计"}},
    "/api/v1/feedhub/sync": {"post": {"summary": "立即同步全部权威开源规则并自动去重合并"}},
    "/api/v1/custom-rules": {"get": {"summary": "自定义规则列表与冲突报告"}, "put": {"summary": "保存自定义规则"}},
    "/api/v1/custom-rules/test": {"post": {"summary": "无副作用沙箱测试"}},
    "/api/v1/custom-rules/penalties": {"get": {"summary": "当前生效惩罚列表"}},
    "/api/v1/ip-groups": {"get": {"summary": "IP 组列表"}, "put": {"summary": "保存自定义 IP 组"}},
    "/api/v1/acl-policy": {"get": {"summary": "黑白优先级与恶意 JA4 情报"}, "put": {"summary": "更新 ACL 与 JA4 策略"}},
    "/api/v1/certs/acme": {"get": {"summary": "托管 HTTPS 证书列表"}, "delete": {"summary": "删除托管证书"}},
    "/api/v1/certs/acme/obtain": {"post": {"summary": "一键申请 Let's Encrypt HTTPS 证书 (HTTP-01)"}},
    "/api/v1/certs/acme/renew": {"post": {"summary": "立即续签 ACME 证书"}},
    "/api/v1/certs/upload": {"post": {"summary": "上传已有 PEM 证书并绑定站点/控制台"}},
    "/api/v1/certs/apply-console": {"post": {"summary": "将指定证书设为控制台 HTTPS 证书"}},
    "/api/v1/certs/download": {"get": {"summary": "下载指定证书公钥 PEM"}},
    "/api/v1/sites/{id}/guards": {"get": {"summary": "单站快捷开关、路径限制表与响应脱敏配置"}, "put": {"summary": "更新单站防护配置"}},
    "/api/v1/sites/{id}/hw-mode": {"post": {"summary": "开启/退出带 TTL 护网只读模式"}},
    "/api/v1/seclang/analyze": {"post": {"summary": "SecLang 规则 L1/L2/L3 兼容分析"}},
    "/api/v1/seclang/exceptions": {"get": {"summary": "查询 CRS Paranoia Level 与带 TTL 例外库"}, "put": {"summary": "更新 CRS Paranoia Level 与例外库"}},
    "/api/v1/system/console-cert": {"get": {"summary": "查看控制台 HTTPS 证书"}, "put": {"summary": "校验并热更换控制台证书"}},
    "/api/v1/system/console-shield": {"get": {"summary": "查询控制台自防护盾运行状态与拦截统计"}},
    "/api/v1/system/notify-channels": {"get": {"summary": "查询多渠道告警通知配置（飞书/钉钉/企业微信）"}, "put": {"summary": "更新多渠道告警通知配置"}},
    "/api/v1/analytics/overview": {"get": {"summary": "流量分析与安全态势总览"}},
    "/api/v1/bigscreen/shares": {"get": {"summary": "大屏只读分享链接列表"}, "post": {"summary": "生成签名大屏分享链接"}},
    "/api/v1/system/self-test": {"post": {"summary": "一键模拟攻击自检"}},
    "/api/v1/system/config-export": {"get": {"summary": "脱敏配置导出"}},
    "/api/v1/system/config-import": {"post": {"summary": "安全策略配置导入（保护密钥与凭据）"}},
    "/api/v1/system/reset-defaults": {"post": {"summary": "恢复出厂默认安全基线"}},
    "/api/v1/system/api-token/rotate": {"post": {"summary": "生成/轮换 API Token"}},
    "/metrics": {"get": {"summary": "Prometheus 0.0.4 实时指标导出"}}
  }
}`
