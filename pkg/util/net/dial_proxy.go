// Copyright 2026 The frp Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package net

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"strings"

	ntlmssp "github.com/Azure/go-ntlmssp"
	libnet "github.com/fatedier/golib/net"
	"golang.org/x/net/proxy"
)

// DialHookProxy returns a hook that asks the proxy a connection was dialed to for
// a tunnel to target.
//
// It stands in for golib's WithProxy, whose handshake has no time limit and runs
// ahead of every other hook, so that nothing can set one for it.
func DialHookProxy(proxyType, proxyAddr string, auth *libnet.ProxyAuth, target string) (libnet.AfterHookFunc, error) {
	var handshake func(ctx context.Context, c net.Conn) (net.Conn, error)
	switch proxyType {
	case "socks5":
		handshake = func(_ context.Context, c net.Conn) (net.Conn, error) {
			return socks5Connect(c, auth, target)
		}
	case "http":
		handshake = func(ctx context.Context, c net.Conn) (net.Conn, error) {
			return c, httpConnect(ctx, c, auth, target)
		}
	case "https":
		handshake = func(ctx context.Context, c net.Conn) (net.Conn, error) {
			host, _, err := net.SplitHostPort(proxyAddr)
			if err != nil {
				host = proxyAddr
			}
			tlsConn := tls.Client(c, &tls.Config{ServerName: host})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return nil, fmt.Errorf("TLS handshake with HTTPS proxy: %w", err)
			}
			return tlsConn, httpConnect(ctx, tlsConn, auth, target)
		}
	case "ntlm":
		handshake = func(ctx context.Context, c net.Conn) (net.Conn, error) {
			return c, ntlmConnect(ctx, c, auth, target)
		}
	default:
		return nil, fmt.Errorf("proxy type must be http, https, socks5 or ntlm, not [%s]", proxyType)
	}

	return func(ctx context.Context, c net.Conn, _ string) (context.Context, net.Conn, error) {
		out, err := handshake(ctx, c)
		if err != nil {
			return nil, nil, err
		}
		return ctx, out, nil
	}, nil
}

// connDialer hands out a connection that is already there.
type connDialer struct {
	net.Conn
}

func (d connDialer) Dial(string, string) (net.Conn, error) {
	return d.Conn, nil
}

func socks5Connect(c net.Conn, auth *libnet.ProxyAuth, target string) (net.Conn, error) {
	var socksAuth *proxy.Auth
	if auth != nil {
		socksAuth = &proxy.Auth{User: auth.Username, Password: auth.Passwd}
	}
	dialer, err := proxy.SOCKS5("tcp", "", socksAuth, connDialer{c})
	if err != nil {
		return nil, err
	}
	return dialer.Dial("tcp", target)
}

func httpConnect(ctx context.Context, c net.Conn, auth *libnet.ProxyAuth, target string) error {
	authorization := ""
	if auth != nil {
		authorization = "Basic " + base64.StdEncoding.EncodeToString([]byte(auth.Username+":"+auth.Passwd))
	}
	resp, err := sendConnect(ctx, c, target, authorization)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("http proxy refused the connection, status code [%d]", resp.StatusCode)
	}
	return nil
}

func ntlmConnect(ctx context.Context, c net.Conn, auth *libnet.ProxyAuth, target string) error {
	authorization := ""
	if auth != nil {
		negotiate, err := ntlmssp.NewNegotiateMessage("", "")
		if err != nil {
			return err
		}
		authorization = "Negotiate " + base64.StdEncoding.EncodeToString(negotiate)
	}
	resp, err := sendConnect(ctx, c, target, authorization)
	if err != nil {
		return err
	}

	encoded, challenged := strings.CutPrefix(resp.Header.Get("Proxy-Authenticate"), "Negotiate ")
	if auth != nil && resp.StatusCode == http.StatusProxyAuthRequired && challenged {
		challenge, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return err
		}
		authenticate, err := ntlmssp.NewAuthenticateMessage(challenge, auth.Username, auth.Passwd, nil)
		if err != nil {
			return err
		}
		resp, err = sendConnect(ctx, c, target, "Negotiate "+base64.StdEncoding.EncodeToString(authenticate))
		if err != nil {
			return err
		}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ntlm proxy refused the connection, status code [%d]", resp.StatusCode)
	}
	return nil
}

func sendConnect(ctx context.Context, c net.Conn, target, authorization string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "http://"+target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if authorization != "" {
		req.Header.Set("Proxy-Authorization", authorization)
	}
	if err := req.Write(c); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return resp, nil
}
