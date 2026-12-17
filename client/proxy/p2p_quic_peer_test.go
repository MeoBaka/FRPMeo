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

//go:build !frps

package proxy

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/pkg/util/xlog"
)

// xudp and xtcp+xudp punch the same hole as xtcp, so they have to refuse a
// QUIC peer other than the visitor frps paired them with for the same reason.
func TestUDPTunnelsAcceptOnlyExpectedQUICPeer(t *testing.T) {
	newBase := func(t *testing.T, cfg *v1.ProxyBaseConfig) *BaseProxy {
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		clientCfg := &v1.ClientCommonConfig{UDPPacketSize: 1500}
		clientCfg.Transport.WireProtocol = wire.ProtocolV2
		clientCfg.Transport.QUIC.Complete()
		return &BaseProxy{baseCfg: cfg, clientCfg: clientCfg, xl: xlog.New(), ctx: ctx}
	}

	for _, tc := range []struct {
		name string
		// prefix is what the visitor writes before the udp messages.
		prefix []byte
		listen func(t *testing.T, backend v1.ProxyBackend, conn *net.UDPConn, raddr *net.UDPAddr)
	}{
		{
			name: "xudp",
			listen: func(t *testing.T, backend v1.ProxyBackend, conn *net.UDPConn, raddr *net.UDPAddr) {
				cfg := &v1.XUDPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p", Type: "xudp", ProxyBackend: backend}}
				(&XUDPProxy{BaseProxy: newBase(t, &cfg.ProxyBaseConfig), cfg: cfg}).listenByQUIC(conn, raddr)
			},
		},
		{
			name:   "xtcp+xudp",
			prefix: []byte{xtcpxudpStreamTagUDP},
			listen: func(t *testing.T, backend v1.ProxyBackend, conn *net.UDPConn, raddr *net.UDPAddr) {
				cfg := &v1.XTCPXUDPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p", Type: "xtcp+xudp", ProxyBackend: backend}}
				(&XTCPXUDPProxy{BaseProxy: newBase(t, &cfg.ProxyBaseConfig), cfg: cfg}).listenByQUIC(conn, raddr, &msg.StartWorkConn{})
			},
		},
	} {
		t.Run(tc.name+" accepts the expected peer", func(t *testing.T) {
			echo := listenUDP4(t)
			go func() {
				buf := make([]byte, 1500)
				for {
					n, from, err := echo.ReadFromUDP(buf)
					if err != nil {
						return
					}
					_, _ = echo.WriteToUDP(buf[:n], from)
				}
			}()
			backend := v1.ProxyBackend{LocalIP: "127.0.0.1", LocalPort: echo.LocalAddr().(*net.UDPAddr).Port}

			listenConn, visitorConn := listenUDP4(t), listenUDP4(t)
			go tc.listen(t, backend, listenConn, visitorConn.LocalAddr().(*net.UDPAddr))

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			stream, err := dialQUICTest(ctx, t, visitorConn, listenConn.LocalAddr()).OpenStreamSync(ctx)
			require.NoError(t, err)
			require.NoError(t, stream.SetDeadline(time.Now().Add(5*time.Second)))
			_, err = stream.Write(tc.prefix)
			require.NoError(t, err)

			rw := msg.NewV2ReadWriter(struct {
				io.Reader
				io.Writer
			}{stream, stream})
			user := &net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 4000}
			require.NoError(t, rw.WriteMsg(&msg.UDPPacket{Content: []byte("ping"), RemoteAddr: user}))
			var got msg.UDPPacket
			require.NoError(t, rw.ReadMsgInto(&got))
			require.Equal(t, "ping", string(got.Content))
		})

		t.Run(tc.name+" refuses another peer", func(t *testing.T) {
			listenConn, expectedConn, strangerConn := listenUDP4(t), listenUDP4(t), listenUDP4(t)
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				tc.listen(t, v1.ProxyBackend{}, listenConn, expectedConn.LocalAddr().(*net.UDPAddr))
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			conn := dialQUICTest(ctx, t, strangerConn, listenConn.LocalAddr())
			for what, done := range map[string]<-chan struct{}{
				"the proxy to stop listening":     returned,
				"the stranger to be disconnected": conn.Context().Done(),
			} {
				select {
				case <-done:
				case <-time.After(5 * time.Second):
					t.Fatal("timed out waiting for " + what)
				}
			}
		})
	}
}
