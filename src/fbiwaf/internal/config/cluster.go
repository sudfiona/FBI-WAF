package config

import (
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"fbiwaf/internal/cluster"
)

var clusterAddrID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

func ValidateCluster(c Cluster) error {
	if !c.Enabled && !c.PublisherEnabled {
		return nil
	}
	if c.MaxNodes < 1 || c.MaxNodes > 10000 || c.TTLSeconds < 1 || c.TTLSeconds > 86400 {
		return fmt.Errorf("max_nodes and ttl_seconds are out of range")
	}
	if !clusterAddrID.MatchString(c.ID) || len(c.AllowedNodeIDs) == 0 || len(c.AllowedNodeIDs) > c.MaxNodes {
		return fmt.Errorf("cluster id and allowed_node_ids are required and bounded")
	}
	if _, err := cluster.NewRegistry(c.ID, c.AllowedNodeIDs, c.MaxNodes, timeSeconds(c.TTLSeconds)); err != nil {
		return err
	}
	if c.Enabled {
		host, port, err := net.SplitHostPort(c.Listen)
		if err != nil || host == "" || port == "" {
			return fmt.Errorf("listen must be host:port")
		}
		if strings.TrimSpace(c.CertFile) == "" || strings.TrimSpace(c.KeyFile) == "" || strings.TrimSpace(c.ClientCAFile) == "" {
			return fmt.Errorf("server cert, key and client CA are required")
		}
		if c.PublisherEnabled && (c.NodeCertFile == c.CertFile || c.NodeKeyFile == c.KeyFile || c.ServerCAFile == c.ClientCAFile) {
			return fmt.Errorf("outbound and listener TLS material must be configured independently")
		}
	}
	if c.PublisherEnabled {
		if c.Endpoint == "" || c.ServerName == "" {
			return fmt.Errorf("outbound endpoint and server_name are required")
		}
		host, port, err := net.SplitHostPort(c.Endpoint)
		if err != nil || host == "" || port == "" || c.ServerName == "" {
			return fmt.Errorf("outbound endpoint and server_name are required")
		}
		if !clusterAddrID.MatchString(c.NodeID) || strings.TrimSpace(c.NodeCertFile) == "" || strings.TrimSpace(c.NodeKeyFile) == "" || strings.TrimSpace(c.ServerCAFile) == "" {
			return fmt.Errorf("outbound node identity and client TLS files are required")
		}
		for _, path := range []string{c.NodeCertFile, c.NodeKeyFile, c.ServerCAFile} {
			if len(path) > 4096 || hasControl(path) {
				return fmt.Errorf("invalid outbound TLS file path")
			}
		}
		if strings.ContainsAny(c.ServerName, "/\\ :\t\r\n") || len(c.ServerName) > 253 {
			return fmt.Errorf("invalid controller server_name")
		}
		identity := "spiffe://fbiwaf/cluster/" + c.ID + "/node/" + c.NodeID
		found := false
		for _, a := range c.AllowedNodeIDs {
			if a == identity {
				found = true
			}
		}
		if !found {
			return fmt.Errorf("node identity must be present in allowed_node_ids")
		}
	}
	return nil
}

func timeSeconds(n int) time.Duration { return time.Duration(n) * time.Second }
