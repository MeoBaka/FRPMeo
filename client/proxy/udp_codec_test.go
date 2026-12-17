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
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
)

// rakNetMagic marks every offline RakNet message.
var rakNetMagic = []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}

// rakNetPing is what a Bedrock client sends to fill in its server list.
func rakNetPing() []byte {
	b := append([]byte{0x01}, make([]byte, 8)...) // id, send time
	b = append(b, rakNetMagic...)
	return append(b, make([]byte, 8)...) // client guid
}

func startUDPEcho(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = conn.WriteToUDP(buf[:n], addr)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// frps relays pe and the udp half of tcp+udp with the packet codec chosen at
// login, so the client side has to read and write that one, not plain messages.
func TestMergedUDPProxiesUseNegotiatedPacketCodec(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   func(t *testing.T) v1.ProxyConfigurer
		start msg.StartWorkConn
		send  []byte
		check func(t *testing.T, reply []byte)
	}{
		{
			name: "tcp+udp",
			cfg: func(t *testing.T) v1.ProxyConfigurer {
				return &v1.TCPUDPProxyConfig{
					ProxyBaseConfig: v1.ProxyBaseConfig{
						Name: "p", Type: "tcp+udp",
						ProxyBackend: v1.ProxyBackend{LocalIP: "127.0.0.1", LocalPort: 9},
					},
					LocalPortUDP: startUDPEcho(t),
				}
			},
			start: msg.StartWorkConn{Protocol: "udp"},
			send:  []byte("hello"),
			check: func(t *testing.T, reply []byte) { require.Equal(t, "hello", string(reply)) },
		},
		{
			name: "pe",
			cfg: func(*testing.T) v1.ProxyConfigurer {
				return &v1.PEProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p", Type: "pe"}}
			},
			send: rakNetPing(),
			check: func(t *testing.T, reply []byte) {
				require.NotEmpty(t, reply)
				require.Equal(t, byte(0x1c), reply[0], "want an unconnected pong")
				require.Contains(t, string(reply), string(rakNetMagic))
			},
		},
	} {
		for codec, wantType := range map[string]uint16{
			"":                        msg.V2TypeUDPPacket,
			wire.UDPPacketCodecBinary: msg.V2TypeUDPPacketBinary,
		} {
			t.Run(tc.name+"/"+codec, func(t *testing.T) {
				pxy := NewProxy(context.Background(), tc.cfg(t), &v1.ClientCommonConfig{
					UDPPacketSize: 1500,
					Transport:     v1.ClientTransportConfig{WireProtocol: wire.ProtocolV2},
				}, nil, nil, nil, codec)
				require.NoError(t, pxy.Run())
				defer pxy.Close()

				frpcSide, frpsSide := net.Pipe()
				defer frpsSide.Close()
				go pxy.InWorkConn(frpcSide, &tc.start)

				_ = frpsSide.SetDeadline(time.Now().Add(5 * time.Second))
				rw, err := msg.NewUDPPacketReadWriter(frpsSide, wire.ProtocolV2, codec)
				require.NoError(t, err)
				user := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 12345}
				require.NoError(t, rw.WriteMsg(&msg.UDPPacket{Content: tc.send, RemoteAddr: user}))

				frame, err := wire.NewConn(frpsSide).ReadFrame()
				require.NoError(t, err)
				require.Equal(t, wantType, binary.BigEndian.Uint16(frame.Payload[:2]))

				var out *msg.UDPPacket
				if wantType == msg.V2TypeUDPPacketBinary {
					out, err = msg.DecodeUDPPacketBinary(frame.Payload[2:])
					require.NoError(t, err)
				} else {
					m, err := msg.DecodeV2MessageFrame(frame)
					require.NoError(t, err)
					out = m.(*msg.UDPPacket)
				}
				require.Equal(t, user.String(), out.RemoteAddr.String())
				tc.check(t, out.Content)
			})
		}
	}
}
