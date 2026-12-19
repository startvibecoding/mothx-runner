package runner

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

func TestSSHResidentLease(test *testing.T) {
	profile, err := newSSHProfile(sshTestTarget(test), test.TempDir())
	if err != nil {
		test.Fatal(err)
	}
	for _, invalid := range []string{"ping", "bad\n", "+bad\n", "=" + strings.Repeat("a", 64) + " {}\n", strings.Repeat("x", execFrameLimit+66) + "\n"} {
		if err := profile.resident(test.Context(), io.NopCloser(strings.NewReader(invalid)), io.Discard, time.Second); err == nil {
			test.Fatal("accepted invalid request")
		}
	}
	input, writer := io.Pipe()
	defer writer.Close()
	var output bytes.Buffer
	finished := make(chan error, 1)
	go func() { finished <- profile.resident(test.Context(), input, &output, 200*time.Millisecond) }()
	if _, err := io.WriteString(writer, "ping\npartial"); err != nil {
		test.Fatal(err)
	}
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(err.Error(), "lease expired") || output.String() != "pong\n" {
			test.Fatalf("lease: %q %v", output.String(), err)
		}
	case <-time.After(3 * time.Second):
		test.Fatal("incomplete packet kept lease alive")
	}
}

func TestSSHResidentChannels(test *testing.T) {
	requireExecServer(test, newTestRunner(test))
	root := test.TempDir()
	profile, err := newSSHProfile(sshTestTarget(test), root)
	if err != nil {
		test.Fatal(err)
	}
	binding, err := json.Marshal(sshBinding{1, strings.Repeat("a", 64), root, strings.Repeat("b", 64), profile.target})
	if err != nil {
		test.Fatal(err)
	}
	var input, output, expected bytes.Buffer
	for index := 0; index < execActiveLimit; index++ {
		fmt.Fprintf(&input, "+%064x %s\n", index, binding)
		expected.WriteString("ok\n")
	}
	fmt.Fprintf(&input, "+%064x %s\n-%064x\n+%064x %s\n+%064x %s\n", execActiveLimit, binding, 0, 0, binding, execActiveLimit, binding)
	expected.WriteString("denied\nok\ndenied\ndenied\n")
	if err := profile.resident(test.Context(), io.NopCloser(&input), &output, time.Minute); err != nil || output.String() != expected.String() {
		test.Fatalf("channels: %q %v", output.String(), err)
	}
	if err := os.Rename(root, root+"-old"); err != nil {
		test.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		test.Fatal(err)
	}
	if channel, err := profile.openChannel(test.Context(), binding); err == nil {
		_ = channel.close()
		test.Fatal("accepted replacement workspace")
	}
}
