package config

import "testing"

func TestValidateClusterSeparatedTLSAndNodeIdentity(t *testing.T) {
	c := Cluster{Enabled: true, Listen: "127.0.0.1:9444", CertFile: "server.crt", KeyFile: "server.key", ClientCAFile: "nodes-ca.crt", ID: "c1", AllowedNodeIDs: []string{"spiffe://fbiwaf/cluster/c1/node/n1"}, MaxNodes: 3, TTLSeconds: 30}
	if err := ValidateCluster(c); err != nil {
		t.Fatal(err)
	}
	c.PublisherEnabled = true
	c.Endpoint = "controller:9444"
	c.ServerName = "controller"
	c.NodeID = "n1"
	c.NodeCertFile = "client.crt"
	c.NodeKeyFile = "client.key"
	c.ServerCAFile = "controller-ca.crt"
	if err := ValidateCluster(c); err != nil {
		t.Fatal(err)
	}
	c.NodeKeyFile = c.KeyFile
	c.ServerCAFile = c.ClientCAFile
	if err := ValidateCluster(c); err == nil {
		t.Fatal("shared server and client key accepted")
	}
	edge := Cluster{PublisherEnabled: true, ID: "c1", AllowedNodeIDs: c.AllowedNodeIDs, MaxNodes: 3, TTLSeconds: 30, Endpoint: "controller:9444", ServerName: "controller", NodeID: "n1", NodeCertFile: "node.crt", NodeKeyFile: "node.key", ServerCAFile: "server-ca.crt"}
	if err := ValidateCluster(edge); err != nil {
		t.Fatalf("publisher-only node must not require a listener: %v", err)
	}
}
