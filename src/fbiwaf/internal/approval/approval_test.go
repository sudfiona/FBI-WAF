package approval

import "testing"

func TestApprovalDualControlLifecycle(t *testing.T) {
	mgr := NewManager(true)
	rec := mgr.Submit("site_change", "切换站点至观察模式", "alice", "发布大促临时排障",
		map[string]any{"mode": "block"},
		map[string]any{"mode": "monitor"},
	)
	if rec.Status != StatusPending || mgr.PendingCount() != 1 {
		t.Fatalf("expected pending record, got %+v", rec)
	}

	// Self-approval blocked under strict dual-control
	if _, err := mgr.Decide(rec.ID, "alice", "self", true); err == nil {
		t.Fatal("expected self-approval rejection in strict dual-control mode")
	}

	// Second operator approves
	approved, err := mgr.Decide(rec.ID, "bob", "已核对变更单", true)
	if err != nil || approved.Status != StatusApproved || approved.DecidedBy != "bob" {
		t.Fatalf("approval failed: %v %+v", err, approved)
	}
	if mgr.PendingCount() != 0 {
		t.Fatalf("expected 0 pending after decision")
	}

	// Rollback supported
	rb, err := mgr.Rollback(rec.ID, "bob", "大促结束恢复阻断")
	if err != nil || rb.Status != StatusRolledBack {
		t.Fatalf("rollback failed: %v %+v", err, rb)
	}
}
