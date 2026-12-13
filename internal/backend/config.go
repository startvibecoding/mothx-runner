// Package backend builds the default platform chain.
package backend

// Config carries host-specific paths into chain construction.
type Config struct {
	// HelperPath points at the mothx-runner binary that implements the shim.
	// Empty lets each backend resolve it from PATH.
	HelperPath string
}
