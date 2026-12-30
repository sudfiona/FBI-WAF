package admin

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/config"
	"fbiwaf/internal/feedhub"
)

type feedHubRuntime interface {
	FeedHub() *feedhub.Hub
}

func (s *Server) feedHub() *feedhub.Hub {
	if rt, ok := s.rt.(feedHubRuntime); ok {
		return rt.FeedHub()
	}
	return nil
}

// --- 17C.9 Semantic Modules APIs ---

func (s *Server) v1SemanticModules(w http.ResponseWriter, r *http.Request, siteID string) {
	if !v1Method(w, r, "GET", "PUT") {
		return
	}
	cfg := s.rt.Config()
	var current *config.SemanticModulesConfig
	if siteID == "" {
		current = cfg.SemanticModules
	} else {
		idx := siteIndex(cfg, siteID)
		if idx < 0 {
			v1Error(w, 404, "site not found")
			return
		}
		current = cfg.Sites[idx].SemanticModules
		if current == nil {
			current = cfg.SemanticModules
		}
	}

	if r.Method == "GET" {
		eff := config.EffectiveSemanticModules(current)
		catalog := make([]map[string]any, 0, len(config.CanonicalSemanticModules))
		for _, m := range config.CanonicalSemanticModules {
			cur := eff.Modules[m.ID]
			catalog = append(catalog, map[string]any{
				"id":    m.ID,
				"name":  m.Name,
				"mode":  cur.Mode,
				"level": cur.Level,
			})
		}
		v1JSON(w, 200, "ok", map[string]any{
			"site_id":  siteID,
			"template": eff.Template,
			"modules":  catalog,
			"presets":  []string{"default", "finance", "internet", "observe", "high_defense", "high_perf"},
		})
		return
	}

	var in struct {
		Template string                               `json:"template"`
		Modules  map[string]config.SemanticModuleRule `json:"modules"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	next := config.SemanticModulesConfig{Template: strings.TrimSpace(in.Template), Modules: in.Modules}
	if err := config.ValidateSemanticModules(&next); err != nil {
		v1Error(w, 400, err.Error())
		return
	}
	err := s.mutate(func(c *config.Config) error {
		cp := next
		if siteID == "" {
			c.SemanticModules = &cp
			return nil
		}
		i := siteIndex(c, siteID)
		if i < 0 {
			return errNotFound
		}
		c.Sites[i].SemanticModules = &cp
		return nil
	})
	if err == nil && s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "SEMANTIC_MODULES_UPDATE", Site: siteID, Msg: fmt.Sprintf("template=%s overrides=%d", next.Template, len(next.Modules))})
	}
	s.v1Mutation(w, err, config.EffectiveSemanticModules(&next))
}

// --- Chapter 8 Authoritative Open-Source Feed Hub APIs ---

func (s *Server) v1FeedHub(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "GET") {
		return
	}
	fh := s.feedHub()
	if fh == nil {
		v1Error(w, 501, "feed hub unavailable")
		return
	}
	v1JSON(w, 200, "ok", fh.Summary())
}

func (s *Server) v1FeedHubSync(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "POST") {
		return
	}
	fh := s.feedHub()
	if fh == nil {
		v1Error(w, 501, "feed hub unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	synced := fh.SyncAll(ctx)
	sum := fh.Summary()
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "FEEDHUB_SYNC", Msg: fmt.Sprintf("synced=%d merged_ips=%d merged_cidrs=%d sigs=%d", synced, sum.MergedIPs, sum.MergedCIDRs, sum.MergedSignatures)})
	}
	v1JSON(w, 200, fmt.Sprintf("已同步 %d 个权威开源情报/规则源并完成自动合并", synced), sum)
}

func (s *Server) v1FeedHubConfig(w http.ResponseWriter, r *http.Request) {
	if !v1Method(w, r, "PUT") {
		return
	}
	fh := s.feedHub()
	if fh == nil {
		v1Error(w, 501, "feed hub unavailable")
		return
	}
	var in struct {
		AutoUpdate  bool            `json:"auto_update"`
		MergeAction string          `json:"merge_action"`
		EnabledMap  map[string]bool `json:"enabled_map"`
	}
	if !v1Decode(w, r, &in) {
		return
	}
	fh.UpdateConfig(feedhub.Config{AutoUpdate: in.AutoUpdate, MergeAction: in.MergeAction}, in.EnabledMap)
	if s.rt.Log() != nil {
		s.rt.Log().Write(audit.Event{Kind: "management", Action: "FEEDHUB_CONFIG", Msg: fmt.Sprintf("auto_update=%v merge_action=%s", in.AutoUpdate, in.MergeAction)})
	}
	v1JSON(w, 200, "开源订阅与自动合并配置已更新", fh.Summary())
}
