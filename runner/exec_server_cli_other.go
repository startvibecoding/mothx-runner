//go:build !linux

package runner

import "errors"

func installedReadiness(string) (*ExecReadiness, error) {
	return nil, errors.New("managed readiness requires Linux")
}
