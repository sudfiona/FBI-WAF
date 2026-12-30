package site

import (
	"net/netip"
	"strings"

	"fbiwaf/internal/config"
)

type ipRange struct {
	lo netip.Addr
	hi netip.Addr
}

// compiledIPSet matches exact IPs in O(1) via map, plus pre-parsed CIDR prefixes
// and IP ranges with zero per-request allocations or string parsing.
type compiledIPSet struct {
	exact    map[netip.Addr]struct{}
	prefixes []netip.Prefix
	ranges   []ipRange
}

func compileIPSet(items []string) compiledIPSet {
	var set compiledIPSet
	for _, raw := range items {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			if p, err := netip.ParsePrefix(item); err == nil {
				set.prefixes = append(set.prefixes, p.Masked())
			}
			continue
		}
		if strings.Contains(item, "-") {
			parts := strings.SplitN(item, "-", 2)
			a, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
			b, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
			if err1 == nil && err2 == nil {
				a, b = a.Unmap(), b.Unmap()
				if a.Compare(b) <= 0 {
					set.ranges = append(set.ranges, ipRange{lo: a, hi: b})
				}
			}
			continue
		}
		if a, err := netip.ParseAddr(item); err == nil {
			if set.exact == nil {
				set.exact = make(map[netip.Addr]struct{}, len(items))
			}
			set.exact[a.Unmap()] = struct{}{}
		}
	}
	return set
}

func (s *compiledIPSet) contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	u := ip.Unmap()
	if s.exact != nil {
		if _, ok := s.exact[u]; ok {
			return true
		}
	}
	for i := range s.prefixes {
		if s.prefixes[i].Contains(u) {
			return true
		}
	}
	for i := range s.ranges {
		if u.Compare(s.ranges[i].lo) >= 0 && u.Compare(s.ranges[i].hi) <= 0 {
			return true
		}
	}
	return false
}

// compiledACL holds pre-parsed global ACL tables stored inside runtimeSnapshot
// so accessControl executes with zero CIDR parsing and zero heap allocations.
type compiledACL struct {
	ipWhitelist  compiledIPSet
	ipBlacklist  compiledIPSet
	countryBlock map[string]struct{}
	countryAllow map[string]struct{}
	methodDeny   map[string]struct{}
	pathBlack    []string
	uaBlackLower []string
	honeypots    []string

	// Original slice lengths to detect in-place whitebox test mutations without Reload().
	wlLen, blLen, cbLen, caLen, mdLen, pbLen, uaLen, hpLen int
}

func compileGlobalACL(acl config.ACL) compiledACL {
	out := compiledACL{
		ipWhitelist: compileIPSet(acl.IPWhitelist),
		ipBlacklist: compileIPSet(acl.IPBlacklist),
		wlLen:       len(acl.IPWhitelist),
		blLen:       len(acl.IPBlacklist),
		cbLen:       len(acl.CountryBlock),
		caLen:       len(acl.CountryAllow),
		mdLen:       len(acl.MethodDeny),
		pbLen:       len(acl.PathBlacklist),
		uaLen:       len(acl.UABlacklist),
		hpLen:       len(acl.Honeypots),
	}
	if len(acl.CountryBlock) > 0 {
		out.countryBlock = make(map[string]struct{}, len(acl.CountryBlock))
		for _, c := range acl.CountryBlock {
			if s := strings.ToUpper(strings.TrimSpace(c)); s != "" {
				out.countryBlock[s] = struct{}{}
			}
		}
	}
	if len(acl.CountryAllow) > 0 {
		out.countryAllow = make(map[string]struct{}, len(acl.CountryAllow))
		for _, c := range acl.CountryAllow {
			if s := strings.ToUpper(strings.TrimSpace(c)); s != "" {
				out.countryAllow[s] = struct{}{}
			}
		}
	}
	if len(acl.MethodDeny) > 0 {
		out.methodDeny = make(map[string]struct{}, len(acl.MethodDeny))
		for _, m := range acl.MethodDeny {
			if s := strings.ToUpper(strings.TrimSpace(m)); s != "" {
				out.methodDeny[s] = struct{}{}
			}
		}
	}
	for _, p := range acl.PathBlacklist {
		if s := strings.TrimSpace(p); s != "" {
			out.pathBlack = append(out.pathBlack, s)
		}
	}
	for _, u := range acl.UABlacklist {
		if s := strings.ToLower(strings.TrimSpace(u)); s != "" {
			out.uaBlackLower = append(out.uaBlackLower, s)
		}
	}
	for _, hp := range acl.Honeypots {
		if s := strings.ToLower(strings.TrimSpace(hp)); s != "" {
			out.honeypots = append(out.honeypots, s)
		}
	}
	return out
}

func (a *compiledACL) matchHoneypot(reqPath string) (string, bool) {
	if len(a.honeypots) == 0 || reqPath == "" {
		return "", false
	}
	lp := strings.ToLower(reqPath)
	for _, hp := range a.honeypots {
		if lp == hp || strings.HasPrefix(lp, hp+"/") {
			return hp, true
		}
	}
	return "", false
}
