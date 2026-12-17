// Copyright 2026 fatedier, fatedier@gmail.com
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

//go:build !frps

package proxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	libio "github.com/fatedier/golib/io"
	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
)

// The same provider serves two kinds of stream. One relayed by frps is encrypted
// with the key frps shares with this client and has its tag inside; one from a
// P2P tunnel is encrypted with the visitor's secret key and has its tag in front,
// as visitors already deployed send it.
func TestXTCPXUDPServesRelayAndTunnelStreams(t *testing.T) {
	const loginKey, secretKey = "login-key", "secret-key"
	user := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 12345}

	local, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer local.Close()
	go func() {
		for {
			c, err := local.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()

	for _, path := range []string{"relay", "tunnel"} {
		for name, tag := range map[string]byte{"tcp": xtcpxudpStreamTagTCP, "udp": xtcpxudpStreamTagUDP} {
			t.Run(path+"/"+name, func(t *testing.T) {
				pxy := NewProxy(context.Background(), &v1.XTCPXUDPProxyConfig{
					ProxyBaseConfig: v1.ProxyBaseConfig{
						Name: "p", Type: "xtcp+xudp",
						ProxyBackend: v1.ProxyBackend{LocalIP: "127.0.0.1", LocalPort: local.Addr().(*net.TCPAddr).Port},
						Transport:    v1.ProxyTransport{UseEncryption: true},
					},
					Secretkey:    secretKey,
					LocalPortUDP: startUDPEcho(t),
				}, &v1.ClientCommonConfig{
					UDPPacketSize: 1500,
					Transport:     v1.ClientTransportConfig{WireProtocol: wire.ProtocolV2},
				}, []byte(loginKey), nil, nil, "").(*XTCPXUDPProxy)

				// The provider dials back over a real socket: a pipe has no
				// buffer, and both sides write first here.
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer ln.Close()
				provider, err := net.Dial("tcp", ln.Addr().String())
				require.NoError(t, err)
				peer, err := ln.Accept()
				require.NoError(t, err)
				defer peer.Close()
				_ = peer.SetDeadline(time.Now().Add(5 * time.Second))

				var stream io.ReadWriteCloser
				if path == "relay" {
					go pxy.InWorkConn(provider, &msg.StartWorkConn{})
					stream, err = libio.WithEncryption(peer, []byte(loginKey))
					require.NoError(t, err)
					_, err = stream.Write([]byte{tag})
				} else {
					go pxy.handleStream(pxy.metrics.countBytes(provider), &msg.StartWorkConn{})
					_, err = peer.Write([]byte{tag})
					require.NoError(t, err)
					stream, err = libio.WithEncryption(peer, []byte(secretKey))
				}
				require.NoError(t, err)

				if name == "tcp" {
					_, err = stream.Write([]byte("hello"))
					require.NoError(t, err)
					buf := make([]byte, 5)
					_, err = io.ReadFull(stream, buf)
					require.NoError(t, err)
					require.Equal(t, "hello", string(buf))
				} else {
					rw := msg.NewV2ReadWriter(stream)
					require.NoError(t, rw.WriteMsg(&msg.UDPPacket{Content: []byte("hello"), RemoteAddr: user}))
					var out msg.UDPPacket
					require.NoError(t, rw.ReadMsgInto(&out))
					require.Equal(t, "hello", string(out.Content))
				}

				// frps counts what it relays; only the tunnel is reported by us.
				if path == "relay" {
					require.Zero(t, pxy.metrics.currentConns())
				} else {
					require.Equal(t, int64(1), pxy.metrics.currentConns())
				}
			})
		}
	}
}
