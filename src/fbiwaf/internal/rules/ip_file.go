package rules

import (
	"fmt"
	"net/netip"
	"strings"
)

const maxFileIPEntries = 8192

// ipFileMatcher holds immutable canonical prefixes and their distinct lengths.
// Lookup is bounded by 33 IPv4 or 129 IPv6 lengths, independent of entry count.
// IPv4-mapped IPv6 remains IPv6: no implicit cross-family matching occurs.
type ipFileMatcher struct {
	prefixes map[netip.Prefix]struct{}
	v4Bits   []int
	v6Bits   []int
}

func (op *OpSpec) prepareIPFile(source string) {
	if op.Name == "ipmatchfromfile" {
		op.ipFile, op.ipFileErr = loadIPFile(source, op.Arg)
	}
}

func loadIPFile(source, argument string) (*ipFileMatcher, error) {
	m := &ipFileMatcher{prefixes: make(map[netip.Prefix]struct{})}
	count := 0
	var v4, v6 [129]bool
	err := loadLocalRuleFiles(source, argument, 1, func(data []byte) error {
		for lineNo, line := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			items := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || (r <= 127 && phraseSpace(byte(r))) })
			for _, item := range items {
				count++
				if count > maxFileIPEntries {
					return fmt.Errorf("IP entry count exceeds %d", maxFileIPEntries)
				}
				var prefix netip.Prefix
				if strings.Contains(item, "/") {
					p, err := netip.ParsePrefix(item)
					if err != nil {
						return fmt.Errorf("invalid IP/CIDR at data line %d", lineNo+1)
					}
					prefix = p.Masked()
				} else {
					addr, err := netip.ParseAddr(item)
					if err != nil || addr.Zone() != "" {
						return fmt.Errorf("invalid IP/CIDR at data line %d", lineNo+1)
					}
					prefix = netip.PrefixFrom(addr, addr.BitLen())
				}
				m.prefixes[prefix] = struct{}{}
				if prefix.Addr().Is4() {
					v4[prefix.Bits()] = true
				} else {
					v6[prefix.Bits()] = true
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for bits := range v4 {
		if v4[bits] {
			m.v4Bits = append(m.v4Bits, bits)
		}
		if v6[bits] {
			m.v6Bits = append(m.v6Bits, bits)
		}
	}
	return m, nil
}

func (m *ipFileMatcher) match(value string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || addr.Zone() != "" {
		return false
	}
	lengths := m.v6Bits
	if addr.Is4() {
		lengths = m.v4Bits
	}
	for _, bits := range lengths {
		if _, ok := m.prefixes[netip.PrefixFrom(addr, bits).Masked()]; ok {
			return true
		}
	}
	return false
}
