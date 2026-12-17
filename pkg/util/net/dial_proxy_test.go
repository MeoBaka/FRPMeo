package net

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	socks5 "github.com/armon/go-socks5"
	libnet "github.com/fatedier/golib/net"
	"github.com/stretchr/testify/require"
)

// dialThroughProxy connects to a proxy served by serve and asks it for target.
func dialThroughProxy(t *testing.T, proxyType string, auth *libnet.ProxyAuth, target string, serve func(net.Conn)) (net.Conn, error) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		serve(c)
	}()

	hook, err := DialHookProxy(proxyType, l.Addr().String(), auth, target)
	require.NoError(t, err)
	raw, err := net.Dial("tcp", l.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
	_, c, err := hook(context.Background(), raw, "ignored:1")
	return c, err
}

func requireEcho(t *testing.T, c net.Conn) {
	t.Helper()
	_, err := c.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(c, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
}

func TestDialHookProxyHTTP(t *testing.T) {
	requests := make(chan *http.Request, 1)
	c, err := dialThroughProxy(t, "http", &libnet.ProxyAuth{Username: "u", Passwd: "p"}, "frps.test:7000", func(c net.Conn) {
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		requests <- req
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
		_, _ = io.Copy(c, c)
	})
	require.NoError(t, err)
	requireEcho(t, c)

	req := <-requests
	require.Equal(t, http.MethodConnect, req.Method)
	require.Equal(t, "frps.test:7000", req.Host)
	require.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("u:p")), req.Header.Get("Proxy-Authorization"))
}

func TestDialHookProxyHTTPRefused(t *testing.T) {
	_, err := dialThroughProxy(t, "http", nil, "frps.test:7000", func(c net.Conn) {
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	})
	require.ErrorContains(t, err, "403")
}

func TestDialHookProxySOCKS5(t *testing.T) {
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer backend.Close()
	go func() {
		c, err := backend.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	server, err := socks5.New(&socks5.Config{Credentials: socks5.StaticCredentials{"u": "p"}})
	require.NoError(t, err)
	serve := func(c net.Conn) { _ = server.ServeConn(c) }

	c, err := dialThroughProxy(t, "socks5", &libnet.ProxyAuth{Username: "u", Passwd: "p"}, backend.Addr().String(), serve)
	require.NoError(t, err)
	requireEcho(t, c)

	_, err = dialThroughProxy(t, "socks5", &libnet.ProxyAuth{Username: "u", Passwd: "wrong"}, backend.Addr().String(), serve)
	require.Error(t, err)
}

func TestDialHookProxyNTLM(t *testing.T) {
	const (
		negotiateUnicode = 1 << 0
		negotiateNTLM    = 1 << 9
		messageTypeAt    = 8
	)
	challenge := make([]byte, 48)
	copy(challenge, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(challenge[messageTypeAt:], 2)
	binary.LittleEndian.PutUint32(challenge[20:], negotiateUnicode|negotiateNTLM)
	copy(challenge[24:], "12345678")

	messageTypes := make(chan uint32, 2)
	c, err := dialThroughProxy(t, "ntlm", &libnet.ProxyAuth{Username: "u", Passwd: "p"}, "frps.test:7000", func(c net.Conn) {
		br := bufio.NewReader(c)
		for _, reply := range []string{
			"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nProxy-Authenticate: Negotiate " +
				base64.StdEncoding.EncodeToString(challenge) + "\r\n\r\n",
			"HTTP/1.1 200 Connection established\r\n\r\n",
		} {
			req, err := http.ReadRequest(br)
			if err != nil {
				return
			}
			message, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(req.Header.Get("Proxy-Authorization"), "Negotiate "))
			if err != nil || len(message) < messageTypeAt+4 {
				return
			}
			messageTypes <- binary.LittleEndian.Uint32(message[messageTypeAt:])
			_, _ = io.WriteString(c, reply)
		}
		_, _ = io.Copy(c, br)
	})
	require.NoError(t, err)
	requireEcho(t, c)
	require.EqualValues(t, 1, <-messageTypes, "negotiate")
	require.EqualValues(t, 3, <-messageTypes, "authenticate")
}

func TestDialHookProxyUnknownType(t *testing.T) {
	_, err := DialHookProxy("ftp", "127.0.0.1:21", nil, "frps.test:7000")
	require.ErrorContains(t, err, "ftp")
}

func TestDialHookProxyObeysDeadline(t *testing.T) {
	for _, proxyType := range []string{"http", "https", "socks5", "ntlm"} {
		t.Run(proxyType, func(t *testing.T) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer l.Close()
			raw, err := net.Dial("tcp", l.Addr().String())
			require.NoError(t, err)
			defer raw.Close()
			require.NoError(t, raw.SetDeadline(time.Now().Add(100*time.Millisecond)))

			hook, err := DialHookProxy(proxyType, l.Addr().String(), nil, "frps.test:7000")
			require.NoError(t, err)
			_, _, err = hook(context.Background(), raw, "")
			var netErr net.Error
			require.True(t, errors.As(err, &netErr) && netErr.Timeout(), "%v", err)
		})
	}
}
