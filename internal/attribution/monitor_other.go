//go:build !darwin

package attribution

import "github.com/startvibecoding/mothx-runner/internal/model"

// Monitor is a no-op on platforms without a kernel sandbox log.
type Monitor struct{}

// Start reports that attribution is unavailable off macOS.
func Start(Options) (*Monitor, error) { return nil, ErrUnsupported }

// SetRootPID is a no-op.
func (m *Monitor) SetRootPID(int) {}

// Stop returns an unavailable report.
func (m *Monitor) Stop() Report { return Report{Status: StatusUnavailable} }

// Recover is a no-op without a kernel log to query.
func (m *Monitor) Recover(paths []string) []model.Violation { return nil }
