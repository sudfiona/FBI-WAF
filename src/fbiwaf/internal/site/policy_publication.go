package site

import (
	"fbiwaf/internal/fusion"
	"fmt"
	"strings"
)

// FusionPolicySnapshot publishes one effective policy/revision pair. Reloads
// cannot mix old site settings with new global settings, and Center policy
// updates cannot race the base-policy read used for this publication.
func (r *Runtime) FusionPolicySnapshot(siteID string) (fusion.Policy, uint64, error) {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	r.mu.RLock()
	cfg := r.cfg
	var selected *Site
	for _, s := range r.sites {
		if s.Cfg.ID == siteID {
			selected = s
			break
		}
	}
	r.mu.RUnlock()
	if selected == nil {
		return fusion.Policy{}, 0, fmt.Errorf("unknown policy site %q", siteID)
	}
	return r.fusion.PublishPolicy(siteID, func(p fusion.Policy) fusion.Policy {
		mode := selected.Cfg.Mode
		if mode == "" {
			mode = cfg.Mode
		}
		enforce := strings.EqualFold(string(mode), "block") && !cfg.Rules.AuditOnly && selected.Cfg.RunMode != "mirror" && (selected.Cfg.Fusion == nil || !p.ObserveOnly)
		p.ObserveOnly = p.ObserveOnly || !enforce || cfg.Rules.AuditOnly
		p.GlobalWhitelistIP = append(p.GlobalWhitelistIP, cfg.ACL.IPWhitelist...)
		p.GlobalWhitelistIP = append(p.GlobalWhitelistIP, selected.Cfg.Whitelist...)
		return p
	})
}
