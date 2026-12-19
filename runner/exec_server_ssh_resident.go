package runner

import (
	"bufio"
	"context"
	"errors"
	"io"
	"time"
)

type sshChannel struct {
	server  *execServer
	ctx     context.Context
	cancel  context.CancelFunc
	cleanup func()
}

func (channel *sshChannel) close() error {
	channel.cancel()
	defer channel.cleanup()
	return channel.server.close()
}

func ServeResidentSSHExec(ctx context.Context, target, workspace string, input io.ReadCloser, output io.Writer) error {
	profile, err := newSSHProfile(target, workspace)
	if err != nil {
		_ = input.Close()
		return err
	}
	return profile.resident(ctx, input, output, time.Minute)
}

func (profile *sshProfile) resident(ctx context.Context, input io.ReadCloser, output io.Writer, lease time.Duration) (result error) {
	service, cancel := context.WithCancel(ctx)
	channels := make(map[string]*sshChannel)
	seen := make(map[string]bool)
	defer func() {
		cancel()
		_ = input.Close()
		for _, channel := range channels {
			result = errors.Join(result, channel.close())
		}
	}()
	type packet struct {
		frame []byte
		err   error
	}
	frames := make(chan packet)
	const prefix = 66
	go func() {
		reader := bufio.NewReaderSize(input, execFrameLimit+prefix)
		for {
			frame, err := reader.ReadSlice('\n')
			if err == io.EOF && len(frame) != 0 {
				err = io.ErrUnexpectedEOF
			}
			select {
			case frames <- packet{append([]byte(nil), frame...), err}:
			case <-service.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	timer := time.NewTimer(lease)
	defer timer.Stop()
	invalid := errors.New("invalid SSH resident frame")
	for {
		var frame []byte
		select {
		case <-service.Done():
			return service.Err()
		case <-timer.C:
			return errors.New("SSH resident lease expired")
		case incoming := <-frames:
			if incoming.err == io.EOF {
				return nil
			}
			if incoming.err != nil {
				return invalid
			}
			frame = incoming.frame
		}
		if service.Err() != nil {
			return service.Err()
		}
		timer.Reset(lease)
		if string(frame) == "ping\n" {
			if err := sendExecFrame(service, output, []byte("pong\n")); err != nil {
				return err
			}
			continue
		}
		if len(frame) < prefix || !sshDigest.Match(frame[1:65]) {
			return invalid
		}
		id := string(frame[1:65])
		channel := channels[id]
		reply := "denied\n"
		switch frame[0] {
		case '-':
			if len(frame) != prefix {
				return invalid
			}
			if channel != nil {
				delete(channels, id)
				if err := channel.close(); err != nil {
					return err
				}
				reply = "ok\n"
			}
		case '+', '=':
			if len(frame) <= prefix+1 || frame[65] != ' ' {
				return invalid
			}
			if frame[0] == '=' {
				if channel == nil {
					return invalid
				}
				request, valid := decodeExecRequest(frame[prefix:])
				response := channel.server.respond(channel.ctx, request, valid)
				if err := sendExecResponse(service, output, response); err != nil {
					return err
				}
				continue
			}
			if !seen[id] && len(seen) < execRecordLimit {
				seen[id] = true
				if len(channels) < execActiveLimit {
					opened, err := profile.openChannel(service, frame[prefix:len(frame)-1])
					if err == nil {
						channels[id] = opened
						reply = "ok\n"
					}
				}
			}
		default:
			return invalid
		}
		if err := sendExecFrame(service, output, []byte(reply)); err != nil {
			return err
		}
	}
}

func (profile *sshProfile) openChannel(ctx context.Context, data []byte) (*sshChannel, error) {
	engine, opts, cleanup, err := profile.bind(data)
	if err != nil {
		return nil, err
	}
	opts.resident = &execResidentPolicy{root: profile.root}
	run, cancel := context.WithCancel(ctx)
	server, err := engine.newExecServer(run, opts)
	if err != nil {
		cancel()
		cleanup()
		return nil, err
	}
	return &sshChannel{server: server, ctx: run, cancel: cancel, cleanup: cleanup}, nil
}
