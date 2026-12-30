package geoip

import (
	"net/netip"
	"strings"
	"sync"
)

// Info describes offline region and IDC classification for an IP address.
type Info struct {
	Country  string `json:"country"`  // ISO-3166-1 alpha-2, e.g. CN, US, LOCAL
	Province string `json:"province,omitempty"`
	ASN      string `json:"asn,omitempty"`
	Org      string `json:"org,omitempty"`
	IsIDC    bool   `json:"is_idc"`
}

// Policy controls region and cloud/IDC access enforcement (internalizing BT-WAF).
type Policy struct {
	Enabled      bool     `json:"enabled"`
	Action       string   `json:"action"` // block | challenge | observe
	CountryBlock []string `json:"country_block"`
	CountryAllow []string `json:"country_allow"`
	BlockIDC     bool     `json:"block_idc"`
}

// Decision summarizes a GeoIP/IDC policy check.
type Decision struct {
	Blocked bool   `json:"blocked"`
	Action  string `json:"action,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Info    Info   `json:"info"`
}

type cidrRule struct {
	prefix netip.Prefix
	info   Info
}

// Engine provides offline GeoIP & IDC lookup plus region access control.
type Engine struct {
	mu     sync.RWMutex
	policy Policy
	rules  []cidrRule
}

// NewEngine initializes the GeoIP/IDC engine with built-in private/cloud CIDR presets.
func NewEngine(policy Policy) *Engine {
	if policy.Action == "" {
		policy.Action = "block"
	}
	e := &Engine{policy: policy}
	e.loadDefaults()
	return e
}

func (e *Engine) loadDefaults() {
	presets := []struct {
		cidr string
		info Info
	}{
		{"127.0.0.0/8", Info{Country: "LOCAL", Org: "Loopback"}},
		{"10.0.0.0/8", Info{Country: "LOCAL", Org: "Private RFC1918"}},
		{"172.16.0.0/12", Info{Country: "LOCAL", Org: "Private RFC1918"}},
		{"192.168.0.0/16", Info{Country: "LOCAL", Org: "Private RFC1918"}},
		{"::1/128", Info{Country: "LOCAL", Org: "Loopback IPv6"}},
		// Representative public cloud / IDC blocks for offline detection
		{"47.74.0.0/15", Info{Country: "CN", Province: "ZJ", ASN: "AS45102", Org: "Alibaba Cloud IDC", IsIDC: true}},
		{"119.28.0.0/15", Info{Country: "CN", Province: "GD", ASN: "AS132203", Org: "Tencent Cloud IDC", IsIDC: true}},
		{"3.0.0.0/9", Info{Country: "US", ASN: "AS16509", Org: "Amazon AWS IDC", IsIDC: true}},
		{"34.64.0.0/10", Info{Country: "US", ASN: "AS15169", Org: "Google Cloud IDC", IsIDC: true}},
		{"20.0.0.0/11", Info{Country: "US", ASN: "AS8075", Org: "Microsoft Azure IDC", IsIDC: true}},
		{"114.114.114.0/24", Info{Country: "CN", Province: "JS", ASN: "AS4134", Org: "ChinaNet"}},
		{"223.5.5.0/24", Info{Country: "CN", Province: "ZJ", ASN: "AS37963", Org: "Alibaba DNS"}},
		{"8.8.8.0/24", Info{Country: "US", ASN: "AS15169", Org: "Google Public DNS", IsIDC: true}},
	}
	for _, p := range presets {
		if pfx, err := netip.ParsePrefix(p.cidr); err == nil {
			e.rules = append(e.rules, cidrRule{prefix: pfx, info: p.info})
		}
	}
}

// AddCIDR appends a custom CIDR mapping (for offline GeoIP/IDC database feeds).
func (e *Engine) AddCIDR(cidr string, info Info) error {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = append(e.rules, cidrRule{prefix: pfx, info: info})
	return nil
}

// SetPolicy updates the region/IDC access control policy.
func (e *Engine) SetPolicy(p Policy) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p.Action == "" {
		p.Action = "block"
	}
	e.policy = p
}

// Policy returns a snapshot of the active GeoIP/IDC policy.
func (e *Engine) Policy() Policy {
	e.mu.RLock()
	defer e.mu.RUnlock()
	cp := e.policy
	cp.CountryBlock = append([]string(nil), e.policy.CountryBlock...)
	cp.CountryAllow = append([]string(nil), e.policy.CountryAllow...)
	return cp
}

// Lookup resolves country/province/IDC metadata for an address.
func (e *Engine) Lookup(addr netip.Addr) Info {
	if !addr.IsValid() {
		return Info{Country: "UNKNOWN"}
	}
	ip := addr.Unmap()
	e.mu.RLock()
	defer e.mu.RUnlock()
	bestBits := -1
	best := Info{Country: "UNKNOWN"}
	for _, r := range e.rules {
		if r.prefix.Contains(ip) && r.prefix.Bits() > bestBits {
			bestBits = r.prefix.Bits()
			best = r.info
		}
	}
	return best
}

// Evaluate applies GeoIP country block/allow lists and IDC restrictions.
func (e *Engine) Evaluate(addr netip.Addr) Decision {
	info := e.Lookup(addr)
	pol := e.Policy()
	if !pol.Enabled || info.Country == "LOCAL" {
		return Decision{Blocked: false, Info: info}
	}
	if pol.BlockIDC && info.IsIDC {
		return Decision{Blocked: true, Action: pol.Action, Reason: "禁止数据中心/云厂商 IDC 访问: " + info.Org, Info: info}
	}
	cc := strings.ToUpper(info.Country)
	if len(pol.CountryAllow) > 0 {
		allowed := false
		for _, c := range pol.CountryAllow {
			if strings.EqualFold(strings.TrimSpace(c), cc) {
				allowed = true
				break
			}
		}
		if !allowed && cc != "UNKNOWN" {
			return Decision{Blocked: true, Action: pol.Action, Reason: "地区不在允许列表: " + cc, Info: info}
		}
	}
	for _, c := range pol.CountryBlock {
		if strings.EqualFold(strings.TrimSpace(c), cc) {
			return Decision{Blocked: true, Action: pol.Action, Reason: "命中地区访问限制: " + cc, Info: info}
		}
	}
	return Decision{Blocked: false, Info: info}
}
