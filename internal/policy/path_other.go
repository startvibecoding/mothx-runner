//go:build !windows

package policy

func canonicalOS(path string) string { return path }
