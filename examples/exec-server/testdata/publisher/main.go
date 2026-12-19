package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/startvibecoding/mothx-runner/runner"
)

func main() {
	if len(os.Args) == 4 && os.Args[1] == "cleanup" {
		stale, err := runner.InspectStaleReadiness(filepath.Join(os.Args[2], "target.json"), os.Args[3])
		if err != nil || stale.Revoke() != nil {
			os.Exit(5)
		}
		return
	}
	if len(os.Args) != 3 {
		os.Exit(2)
	}
	directory, workspace := os.Args[1], os.Args[2]
	services := runner.ReadinessServices{Docker: &runner.ReadinessService{
		Socket: filepath.Join(directory, "ping.sock"), UID: uint32(os.Geteuid()), PID: int32(os.Getppid()),
	}}
	publication, err := runner.PublishExecReadiness(filepath.Join(directory, "target.json"), workspace, services)
	if err != nil {
		os.Exit(3)
	}
	fmt.Println("published")
	_, err = io.Copy(io.Discard, os.Stdin)
	if revokeErr := publication.Revoke(); revokeErr != nil || err != nil {
		os.Exit(4)
	}
}
