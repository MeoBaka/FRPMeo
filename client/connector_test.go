package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/samber/lo"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/transport"
	netpkg "github.com/fatedier/frp/pkg/util/net"
)

func newTestTCPListener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func newTestConnector(t *testing.T, addr net.Addr, protocol, proxyURL string, tcpMux bool, timeout time.Duration) *defaultConnectorImpl {
	t.Helper()
	cfg := &v1.ClientCommonConfig{ServerAddr: "127.0.0.1", ServerPort: addr.(*net.TCPAddr).Port}
	cfg.Transport.Protocol = protocol
	cfg.Transport.TCPMux = lo.ToPtr(tcpMux)
	require.NoError(t, cfg.Complete())
	cfg.Transport.ProxyURL = proxyURL
	c := NewConnector(context.Background(), cfg).(*defaultConnectorImpl)

	require.GreaterOrEqual(t, c.handshakeTimeout, minHandshakeTimeout)
	c.handshakeTimeout = timeout
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func requireReturns(t *testing.T, f func() error) error {
	t.Helper()
	result := make(chan error, 1)
	go func() { result <- f() }()
	select {
	case err := <-result:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for a server that does not answer")
		return nil
	}
}

// A server, or whatever stands in front of it, may accept the connection and then
// say nothing. The client has to give up and try again.
func TestConnectorGivesUpOnSilentServer(t *testing.T) {
	for _, tc := range []struct{ protocol, proxyScheme string }{
		{"tcp", ""},
		{"websocket", ""},
		{"wss", ""},
		{"tcp", "http"},
		{"tcp", "https"},
		{"tcp", "socks5"},
		{"tcp", "ntlm"},
	} {
		for _, tcpMux := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s proxy=%s tcpMux=%t", tc.protocol, tc.proxyScheme, tcpMux), func(t *testing.T) {
				l := newTestTCPListener(t)
				proxyURL := ""
				if tc.proxyScheme != "" {
					proxyURL = tc.proxyScheme + "://" + l.Addr().String()
				}
				c := newTestConnector(t, l.Addr(), tc.protocol, proxyURL, tcpMux, 100*time.Millisecond)
				err := requireReturns(t, func() error {
					if err := c.Open(); err != nil {
						return err
					}
					conn, err := c.Connect()
					if err == nil {
						_ = conn.Close()
					}
					return err
				})
				require.Error(t, err)
			})
		}
	}
}

func TestConnectorStopsWaitingWhenCanceled(t *testing.T) {
	l := newTestTCPListener(t)
	c := newTestConnector(t, l.Addr(), "websocket", "", false, time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	c.ctx = ctx
	time.AfterFunc(100*time.Millisecond, cancel)
	require.Error(t, requireReturns(t, func() error {
		_, err := c.Connect()
		return err
	}))
}

// The time limit is for the handshakes: a connection that stays quiet afterwards
// must not be cut by it.
func TestConnectorHandshakeDeadlineIsCleared(t *testing.T) {
	serverTLS, err := transport.NewServerTLSConfig("", "", "")
	require.NoError(t, err)
	serve := func(l net.Listener) {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				out, _, _, err := netpkg.CheckAndEnableTLSServerConnWithTimeout(c, serverTLS, false, 10*time.Second)
				if err == nil {
					_, _ = io.Copy(out, out)
				}
			}()
		}
	}
	proxyTo := func(target string) net.Listener {
		l := newTestTCPListener(t)
		go func() {
			c, err := l.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			up, err := net.Dial("tcp", target)
			if err != nil {
				return
			}
			defer up.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
			go func() { _, _ = io.Copy(up, br) }()
			_, _ = io.Copy(c, up)
		}()
		return l
	}

	for name, setup := range map[string]func(l net.Listener) (protocol, proxyURL string){
		"tcp": func(l net.Listener) (string, string) {
			go serve(l)
			return "tcp", ""
		},
		"websocket": func(l net.Listener) (string, string) {
			go serve(netpkg.NewWebsocketListener(l))
			return "websocket", ""
		},
		"wss": func(l net.Listener) (string, string) {
			go serve(netpkg.NewWebsocketListener(tls.NewListener(l, serverTLS)))
			return "wss", ""
		},
		"http proxy": func(l net.Listener) (string, string) {
			go serve(l)
			return "tcp", "http://" + proxyTo(l.Addr().String()).Addr().String()
		},
		"websocket over http proxy": func(l net.Listener) (string, string) {
			go serve(netpkg.NewWebsocketListener(l))
			return "websocket", "http://" + proxyTo(l.Addr().String()).Addr().String()
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			l := newTestTCPListener(t)
			protocol, proxyURL := setup(l)
			const timeout = 2 * time.Second
			c := newTestConnector(t, l.Addr(), protocol, proxyURL, false, timeout)
			conn, err := c.Connect()
			require.NoError(t, err)
			defer conn.Close()

			time.Sleep(timeout + 200*time.Millisecond)
			_, err = conn.Write([]byte("ping"))
			require.NoError(t, err)
			buf := make([]byte, 4)
			require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, err = io.ReadFull(conn, buf)
			require.NoError(t, err)
			require.Equal(t, "ping", string(buf))
		})
	}
}
