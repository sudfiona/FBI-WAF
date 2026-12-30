package update

import "path/filepath"

// Directory layout under Options.Root:
//
//	<root>/current/<id>            live files the WAF reads
//	<root>/versions/<version>/     immutable snapshot of an applied version
//	<root>/state.json              commit point (which version is installed)
//	<root>/.tmp/<version>-<rand>/  staging area, discarded on any failure
//	<root>/.lock/                  cross-process lock directory
func currentDir(root string) string { return filepath.Join(root, "current") }

func versionsDir(root string) string { return filepath.Join(root, "versions") }

func versionDir(root, version string) string { return filepath.Join(versionsDir(root), version) }

func versionManifestPath(root, version string) string {
	return filepath.Join(versionDir(root, version), "manifest.json")
}

func tmpRoot(root string) string { return filepath.Join(root, ".tmp") }

func statePath(root string) string { return filepath.Join(root, "state.json") }

func lockDir(root string) string { return filepath.Join(root, ".lock") }
