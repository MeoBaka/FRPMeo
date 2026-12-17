package net

import (
	"errors"
	"net"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/fatedier/golib/net/mux"
	"github.com/stretchr/testify/require"
)

// failingListener fails Accept with err a number of times, or for good when
// failures is negative, before accepting from the real listener.
type failingListener struct {
	net.Listener
	err      error
	failures int
}

func (l *failingListener) Accept() (net.Conn, error) {
	if l.failures != 0 {
		l.failures--
		return nil, &net.OpError{Op: "accept", Net: "tcp", Err: l.err}
	}
	return l.Listener.Accept()
}

func newFailingListener(t *testing.T, err error, failures int) net.Listener {
	t.Helper()
	l, listenErr := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, listenErr)
	t.Cleanup(func() { _ = l.Close() })
	return NewRetryListener(&failingListener{Listener: l, err: err, failures: failures})
}

func TestRetryListenerKeepsAccepting(t *testing.T) {
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.ENOBUFS} {
		t.Run(errno.Error(), func(t *testing.T) {
			l := newFailingListener(t, os.NewSyscallError("accept", errno), 3)

			c, err := net.Dial("tcp", l.Addr().String())
			require.NoError(t, err)
			defer c.Close()

			accepted, err := l.Accept()
			require.NoError(t, err)
			_ = accepted.Close()
		})
	}
}

// The multiplexer behind frps' bindPort stops serving on any error it does not
// know to be temporary, ENOBUFS among them.
func TestRetryListenerKeepsMuxServing(t *testing.T) {
	l := newFailingListener(t, os.NewSyscallError("accept", syscall.ENOBUFS), 3)
	m := mux.NewMux(l)
	defaultLn := m.DefaultListener()
	served := make(chan error, 1)
	go func() { served <- m.Serve() }()

	c, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	defer c.Close()
	_, err = c.Write([]byte("hi"))
	require.NoError(t, err)

	accepted, err := defaultLn.Accept()
	require.NoError(t, err)
	_ = accepted.Close()

	require.NoError(t, l.Close())
	select {
	case err := <-served:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("the multiplexer is still serving a closed listener")
	}
}

func TestRetryListenerCloseEndsAccept(t *testing.T) {
	for name, failures := range map[string]int{"waiting for a connection": 0, "waiting to retry": -1} {
		t.Run(name, func(t *testing.T) {
			l := newFailingListener(t, errors.New("no sockets left"), failures)
			result := make(chan error, 1)
			go func() {
				_, err := l.Accept()
				result <- err
			}()
			time.Sleep(50 * time.Millisecond)

			require.NoError(t, l.Close())
			_ = l.Close()
			select {
			case err := <-result:
				require.ErrorIs(t, err, net.ErrClosed)
			case <-time.After(5 * time.Second):
				t.Fatal("Accept did not return")
			}
		})
	}
}
