package fusion

// Go does not provide portable directory fsync on Windows. File contents are
// synced and rename is atomic, but sudden power-loss durability is not promised.
func syncPolicyDir(string) error { return nil }
