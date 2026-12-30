package admin

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net/url"
	"testing"
	"time"

	"fbiwaf/internal/audit"
	"fbiwaf/internal/cluster"
)

func TestV1NodesShowsActualPartialRegistryAndRemoteDrainUnsupported(t *testing.T) {
	s, _ := newV1Test(t)
	uri, _ := url.Parse("spiffe://fbiwaf/cluster/c1/node/n2")
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node"}, URIs: []*url.URL{uri}}
	reg, err := cluster.NewRegistry("c1", []string{uri.String()}, 1, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.SetSelfID("n1"); err != nil {
		t.Fatal(err)
	}
	qps := 0.5
	p95 := int64(33)
	if _, err = reg.Heartbeat(cert, cluster.Metrics{QPS: &qps, P95: &p95, Samples: 2}); err != nil {
		t.Fatal(err)
	}
	s.SetNodeRegistry(reg)
	w := requestV1(s, "GET", "/api/v1/nodes", "", s.rt.Config().Admin.APIToken, nil)
	assertEnvelope(t, w, 200)
	var body struct {
		Data struct {
			Nodes   []map[string]any `json:"nodes"`
			Cluster bool             `json:"cluster_supported"`
			Partial bool             `json:"partial"`
			Drain   bool             `json:"remote_drain_supported"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Data.Cluster || !body.Data.Partial || body.Data.Drain || len(body.Data.Nodes) != 2 {
		t.Fatalf("wrong cluster disclosure: %s", w.Body.String())
	}
	if body.Data.Nodes[1]["id"] != "n2" || body.Data.Nodes[1]["qps"] != 0.5 || body.Data.Nodes[1]["latency_p95_ms"] != float64(33) {
		t.Fatalf("remote values not measured/preserved: %s", w.Body.String())
	}
}

func TestV1LocalRollingMetrics(t *testing.T) {
	s, rt := newV1Test(t)
	l, err := audit.New(t.TempDir(), 1, 100, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	rt.logger = l
	l.Write(audit.Event{Time: time.Now().Add(-time.Second), Action: "policy_sync"})
	l.Write(audit.Event{Time: time.Now().Add(-time.Second), Kind: "management", Action: "panic", Method: "GET", URI: "/admin"})
	for _, path := range []string{"/api/v1/stats/overview", "/api/v1/nodes"} {
		w := requestV1(s, "GET", path, "", rt.cfg.Admin.APIToken, nil)
		assertEnvelope(t, w, 200)
		var body struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		data := body.Data
		if path == "/api/v1/nodes" {
			data = data["nodes"].([]any)[0].(map[string]any)
			if body.Data["cluster_supported"] != false {
				t.Fatal("invented cluster")
			}
		}
		if data["qps"] != nil || data["latency_p95_ms"] != nil {
			t.Fatalf("empty metrics: %s", w.Body.String())
		}
	}
	for i := 1; i <= 20; i++ {
		l.Write(audit.Event{Kind: audit.KindRequest, LatencyAvailable: true, Time: time.Now().Add(-time.Second), Latency: int64(i), Action: "pass"})
	}
	for _, path := range []string{"/api/v1/stats/overview", "/api/v1/nodes"} {
		w := requestV1(s, "GET", path, "", rt.cfg.Admin.APIToken, nil)
		var body struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		data := body.Data
		if path == "/api/v1/nodes" {
			data = data["nodes"].([]any)[0].(map[string]any)
		}
		if data["qps"] != 20.0/60 || data["latency_p95_ms"] != float64(19) {
			t.Fatalf("actual metrics: %s", w.Body.String())
		}
	}
}

func TestV1TimeseriesBucketBoundaryAndUnavailableLatency(t *testing.T) {
	s, rt := newV1Test(t)
	l, err := audit.New(t.TempDir(), 1, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	rt.logger = l
	l.Write(audit.Event{Kind: audit.KindRequest, Time: time.Unix(1800000059, 999999999), Action: "logonly", RawBlock: true})
	l.Write(audit.Event{Kind: audit.KindRequest, LatencyAvailable: true, Time: time.Unix(1800000060, 0), Latency: 9, Action: "pass"})
	l.Write(audit.Event{Time: time.Unix(1800000060, 0), Action: "policy_sync"})
	l.Write(audit.Event{Kind: "management", Time: time.Unix(1800000060, 0), Action: "deny", Latency: 10000})
	l.Write(audit.Event{Time: time.Unix(1800000120, 0), Action: "pass", Method: "GET", URI: "/legacy"})
	w := requestV1(s, "GET", "/api/v1/stats/timeseries?bucket_seconds=60", "", rt.cfg.Admin.APIToken, nil)
	var body struct {
		Data struct {
			Classification struct {
				Excluded int `json:"excluded_events"`
			} `json:"classification"`
			Series []struct {
				At      int64   `json:"at"`
				P95     *int64  `json:"latency_p95_ms"`
				QPS     float64 `json:"qps"`
				Blocked int     `json:"blocked"`
				Passed  int     `json:"passed"`
			} `json:"series"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	rows := body.Data.Series
	if body.Data.Classification.Excluded != 3 {
		t.Fatalf("missing exclusion disclosure: %s", w.Body.String())
	}
	if len(rows) != 2 || rows[0].At != 1800000000 || rows[1].At != 1800000060 || rows[0].P95 != nil || *rows[1].P95 != 9 || rows[0].QPS != 1.0/60 || rows[0].Blocked != 1 || rows[0].Passed != 0 {
		t.Fatalf("bucket metrics: %s", w.Body.String())
	}
}
