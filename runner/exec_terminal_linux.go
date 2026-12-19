package runner

import (
	"github.com/startvibecoding/mothx-runner/internal/exec"
	"golang.org/x/sys/unix"
	"os"
)

func openExecTerminal() (*exec.Terminal, error) {
	descriptor, err := unix.Open("/dev/ptmx", unix.O_CLOEXEC|unix.O_NOCTTY|unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	master := os.NewFile(uintptr(descriptor), "pty-master")
	if err := unix.IoctlSetPointerInt(descriptor, unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, err
	}
	peer, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(descriptor), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
	if errno != 0 {
		_ = master.Close()
		return nil, errno
	}
	slave := os.NewFile(peer, "pty-slave")
	attrs, err := unix.IoctlGetTermios(int(peer), unix.TCGETS)
	if err == nil {
		attrs.Lflag &^= unix.ECHO | unix.ECHONL
		attrs.Oflag &^= unix.ONLCR
		err = unix.IoctlSetTermios(int(peer), unix.TCSETS, attrs)
	}
	if err == nil {
		err = unix.IoctlSetWinsize(int(peer), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80})
	}
	if err != nil {
		_ = slave.Close()
		_ = master.Close()
		return nil, err
	}
	return &exec.Terminal{Master: master, Slave: slave}, nil
}
