package config

import (
	"fmt"
	"net"
	"regexp"
	"strings"
)

// PolicySync is a startup-only, single-site outbound mTLS subscription.
type PolicySync struct {
	Enabled        bool   `json:"enabled"`
	Endpoint       string `json:"endpoint"`
	SiteID         string `json:"site_id"`
	NodeID         string `json:"node_id"`
	ClientCertFile string `json:"client_cert_file"`
	ClientKeyFile  string `json:"client_key_file"`
	CAFile         string `json:"ca_file"`
	ServerName     string `json:"server_name"`
}

var policySyncID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func ValidatePolicySync(p PolicySync, sites []Site) error {
	if !p.Enabled {
		return nil
	}
	host, port, err := net.SplitHostPort(p.Endpoint)
	if err != nil || host == "" || port == "" || strings.ContainsAny(host, "/\\ \t\r\n") {
		return fmt.Errorf("endpoint must be host:port")
	}
	if _, err := net.LookupPort("tcp", port); err != nil {
		return fmt.Errorf("invalid endpoint port")
	}
	if !policySyncID.MatchString(p.SiteID) || !policySyncID.MatchString(p.NodeID) {
		return fmt.Errorf("site_id and node_id require canonical identifiers")
	}
	found := false
	for _, site := range sites {
		if site.ID == p.SiteID || site.ID == "" && site.Name == p.SiteID {
			found = true
		}
	}
	if !found {
		return fmt.Errorf("site_id must identify a configured site")
	}
	for _, path := range []string{p.ClientCertFile, p.ClientKeyFile, p.CAFile} {
		if strings.TrimSpace(path) == "" || len(path) > 4096 || hasControl(path) {
			return fmt.Errorf("client certificate, key and CA paths are required and must be valid")
		}
	}
	if p.ServerName == "" || len(p.ServerName) > 253 || strings.ContainsAny(p.ServerName, "/\\ :\t\r\n") {
		return fmt.Errorf("server_name is required and must be a TLS hostname or IP")
	}
	return nil
}
