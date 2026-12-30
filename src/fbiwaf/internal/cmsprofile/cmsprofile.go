package cmsprofile

import (
	"path"
	"sort"
	"strings"
	"sync"
)

// Profile describes a defensive virtual-patch and route-hardening bundle
// for a CMS, enterprise OA, or middleware framework (internalizing BT-WAF
// 26+ CMS hardening profiles into the unified FBI-WAF engine).
type Profile struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Category       string   `json:"category"` // cms | oa | middleware
	Description    string   `json:"description"`
	ProtectedPaths []string `json:"protected_paths"`
	NoExecPrefixes []string `json:"noexec_prefixes,omitempty"`
	RuleTags       []string `json:"rule_tags"`
	Enabled        bool     `json:"enabled"`
}

// Match records a defensive profile hit during request evaluation.
type Match struct {
	ProfileID   string `json:"profile_id"`
	ProfileName string `json:"profile_name"`
	Category    string `json:"category"`
	Reason      string `json:"reason"`
	Path        string `json:"path"`
}

// Registry manages the built-in 26+ CMS/OA/Middleware protection profiles.
type Registry struct {
	mu       sync.RWMutex
	profiles map[string]*Profile
	order    []string
}

// NewRegistry initializes the registry with 26 built-in defensive profiles.
func NewRegistry() *Registry {
	r := &Registry{profiles: make(map[string]*Profile, 32)}
	for _, p := range builtinProfiles() {
		cp := p
		r.profiles[cp.ID] = &cp
		r.order = append(r.order, cp.ID)
	}
	return r
}

// List returns all profiles in deterministic order.
func (r *Registry) List() []Profile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Profile, 0, len(r.order))
	for _, id := range r.order {
		p := r.profiles[id]
		cp := *p
		cp.ProtectedPaths = append([]string(nil), p.ProtectedPaths...)
		cp.NoExecPrefixes = append([]string(nil), p.NoExecPrefixes...)
		cp.RuleTags = append([]string(nil), p.RuleTags...)
		out = append(out, cp)
	}
	return out
}

// SetEnabled toggles a profile by ID.
func (r *Registry) SetEnabled(id string, enabled bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.profiles[id]
	if !ok {
		return false
	}
	p.Enabled = enabled
	return true
}

// EnabledCount returns the number of enabled profiles.
func (r *Registry) EnabledCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, p := range r.profiles {
		if p.Enabled {
			n++
		}
	}
	return n
}

// Evaluate checks a normalized request path against enabled profiles (or a
// specific site subset when siteProfiles is non-empty).
func (r *Registry) Evaluate(rawPath string, siteProfiles []string) *Match {
	clean := strings.ToLower(path.Clean("/" + rawPath))
	var allow map[string]bool
	if len(siteProfiles) > 0 {
		allow = make(map[string]bool, len(siteProfiles))
		for _, id := range siteProfiles {
			allow[id] = true
		}
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, id := range r.order {
		p := r.profiles[id]
		if allow != nil {
			if !allow[id] {
				continue
			}
		} else if !p.Enabled {
			continue
		}
		for _, pref := range p.ProtectedPaths {
			lp := strings.ToLower(pref)
			if strings.HasPrefix(clean, lp) || strings.Contains(clean, lp) {
				return &Match{
					ProfileID:   p.ID,
					ProfileName: p.Name,
					Category:    p.Category,
					Reason:      "命中专项加固受限入口: " + pref,
					Path:        clean,
				}
			}
		}
	}
	return nil
}

// Categories returns counts grouped by category for console summaries.
func (r *Registry) Categories() map[string]int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	counts := map[string]int{}
	for _, p := range r.profiles {
		counts[p.Category]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return counts
}

func builtinProfiles() []Profile {
	return []Profile{
		{ID: "wordpress", Name: "WordPress", Category: "cms", Description: "保护 xmlrpc、wp-config 及上传目录脚本执行", ProtectedPaths: []string{"/xmlrpc.php", "/wp-config.php.bak", "/wp-admin/install.php"}, NoExecPrefixes: []string{"/wp-content/uploads"}, RuleTags: []string{"cms", "wordpress"}, Enabled: true},
		{ID: "thinkphp", Name: "ThinkPHP", Category: "cms", Description: "加固框架路由调用与运行时日志暴露", ProtectedPaths: []string{"/runtime/log/", "/.env"}, NoExecPrefixes: []string{"/public/uploads"}, RuleTags: []string{"cms", "thinkphp"}, Enabled: true},
		{ID: "dedecms", Name: "DedeCMS", Category: "cms", Description: "加固后台管理入口与历史插件目录", ProtectedPaths: []string{"/data/backupdata/", "/install/index.php"}, NoExecPrefixes: []string{"/uploads"}, RuleTags: []string{"cms", "dedecms"}, Enabled: true},
		{ID: "discuz", Name: "Discuz!", Category: "cms", Description: "加固数据缓存与附件目录脚本执行", ProtectedPaths: []string{"/config/config_global.php.bak", "/uc_server/data/"}, NoExecPrefixes: []string{"/data/attachment"}, RuleTags: []string{"cms", "discuz"}, Enabled: true},
		{ID: "drupal", Name: "Drupal", Category: "cms", Description: "加固站点配置与核心更新入口", ProtectedPaths: []string{"/sites/default/settings.php.bak", "/CHANGELOG.txt"}, NoExecPrefixes: []string{"/sites/default/files"}, RuleTags: []string{"cms", "drupal"}, Enabled: true},
		{ID: "joomla", Name: "Joomla", Category: "cms", Description: "加固配置备份与安装向导入口", ProtectedPaths: []string{"/configuration.php.bak", "/installation/index.php"}, NoExecPrefixes: []string{"/images"}, RuleTags: []string{"cms", "joomla"}, Enabled: true},
		{ID: "typecho", Name: "Typecho", Category: "cms", Description: "加固安装脚本与附件目录", ProtectedPaths: []string{"/install.php", "/config.inc.php.bak"}, NoExecPrefixes: []string{"/usr/uploads"}, RuleTags: []string{"cms", "typecho"}, Enabled: true},
		{ID: "zblog", Name: "Z-BlogPHP", Category: "cms", Description: "加固上传与主题目录安全边界", ProtectedPaths: []string{"/zb_users/c_option.php.bak"}, NoExecPrefixes: []string{"/zb_users/upload"}, RuleTags: []string{"cms", "zblog"}, Enabled: true},
		{ID: "halo", Name: "Halo", Category: "cms", Description: "加固后台接口与备份路径", ProtectedPaths: []string{"/api/admin/backups/work-dir"}, RuleTags: []string{"cms", "halo"}, Enabled: true},
		{ID: "magento", Name: "Magento", Category: "cms", Description: "加固配置导出与媒体上传目录", ProtectedPaths: []string{"/app/etc/local.xml", "/app/etc/env.php"}, NoExecPrefixes: []string{"/pub/media"}, RuleTags: []string{"cms", "magento"}, Enabled: true},
		{ID: "phpcms", Name: "PHPCMS", Category: "cms", Description: "加固缓存目录与配置暴露入口", ProtectedPaths: []string{"/caches/configs/database.php.bak"}, NoExecPrefixes: []string{"/uploadfile"}, RuleTags: []string{"cms", "phpcms"}, Enabled: true},
		{ID: "empirecms", Name: "帝国 CMS", Category: "cms", Description: "加固备份目录与上传路径", ProtectedPaths: []string{"/e/data/dbcache/", "/e/install/"}, NoExecPrefixes: []string{"/d/file"}, RuleTags: []string{"cms", "empirecms"}, Enabled: true},
		{ID: "ecology_oa", Name: "泛微 e-cology OA", Category: "oa", Description: "加固旧版 Servlet 与敏感管理入口", ProtectedPaths: []string{"/weaver/bsh.servlet.BshServlet", "/weaver/org.springframework"}, RuleTags: []string{"oa", "ecology"}, Enabled: true},
		{ID: "seeyon_oa", Name: "致远 OA", Category: "oa", Description: "加固静态调试与未授权表单入口", ProtectedPaths: []string{"/seeyon/thirdpartyController.do", "/seeyon/htmlofficeservlet"}, RuleTags: []string{"oa", "seeyon"}, Enabled: true},
		{ID: "yonyou_nc", Name: "用友 NC / U8", Category: "oa", Description: "加固管理控制台与内部 Servlet 边界", ProtectedPaths: []string{"/servlet/~ic/bsh.servlet.BshServlet", "/uapws/service"}, RuleTags: []string{"oa", "yonyou"}, Enabled: true},
		{ID: "tongda_oa", Name: "通达 OA", Category: "oa", Description: "加固内部接口与上传目录边界", ProtectedPaths: []string{"/ispirit/interface/gateway.php", "/mac/gateway.php"}, NoExecPrefixes: []string{"/attach"}, RuleTags: []string{"oa", "tongda"}, Enabled: true},
		{ID: "landray_oa", Name: "蓝凌 OA", Category: "oa", Description: "加固外部配置与调试页面", ProtectedPaths: []string{"/sys/ui/extend/varkind/custom.jsp", "/admin.do"}, RuleTags: []string{"oa", "landray"}, Enabled: true},
		{ID: "ruoyi", Name: "若依 RuoYi", Category: "oa", Description: "加固监控面板与定时任务管理入口", ProtectedPaths: []string{"/druid/index.html", "/monitor/job"}, RuleTags: []string{"oa", "ruoyi"}, Enabled: true},
		{ID: "spring_actuator", Name: "Spring Boot Actuator", Category: "middleware", Description: "收口内部健康、环境与堆转储管理端点", ProtectedPaths: []string{"/actuator/env", "/actuator/heapdump", "/actuator/jolokia", "/actuator/gateway"}, RuleTags: []string{"middleware", "spring"}, Enabled: true},
		{ID: "druid_console", Name: "Alibaba Druid", Category: "middleware", Description: "保护数据源监控面板未授权访问", ProtectedPaths: []string{"/druid/sql.html", "/druid/websession.html"}, RuleTags: []string{"middleware", "druid"}, Enabled: true},
		{ID: "nacos", Name: "Nacos", Category: "middleware", Description: "加固配置中心敏感管理 API 边界", ProtectedPaths: []string{"/nacos/v1/auth/users", "/nacos/v1/cs/configs"}, RuleTags: []string{"middleware", "nacos"}, Enabled: false},
		{ID: "xxl_job", Name: "XXL-JOB", Category: "middleware", Description: "保护执行器调度与管理控制台", ProtectedPaths: []string{"/xxl-job-admin/jobinfo", "/run"}, RuleTags: []string{"middleware", "xxljob"}, Enabled: false},
		{ID: "solr", Name: "Apache Solr", Category: "middleware", Description: "收口索引管理与核心配置 API", ProtectedPaths: []string{"/solr/admin/cores", "/solr/admin/info/system"}, RuleTags: []string{"middleware", "solr"}, Enabled: true},
		{ID: "h2_console", Name: "H2 Database Console", Category: "middleware", Description: "禁止公网暴露内存数据库调试台", ProtectedPaths: []string{"/h2-console/", "/h2-console/login.do"}, RuleTags: []string{"middleware", "h2"}, Enabled: true},
		{ID: "grafana", Name: "Grafana", Category: "middleware", Description: "保护插件静态路径与内部调试端点", ProtectedPaths: []string{"/public/plugins/", "/api/admin/settings"}, RuleTags: []string{"middleware", "grafana"}, Enabled: false},
		{ID: "gitlab", Name: "GitLab", Category: "middleware", Description: "保护内部 GraphQL 敏感调试与导入路径", ProtectedPaths: []string{"/-/metrics", "/admin/sidekiq"}, RuleTags: []string{"middleware", "gitlab"}, Enabled: false},
	}
}
