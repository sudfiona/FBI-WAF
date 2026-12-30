package fusion

// File contents are flushed before rename. Windows directory power-loss
// durability depends on the filesystem and is not claimed by this adapter.
func syncFeedbackDir(string) error { return nil }
