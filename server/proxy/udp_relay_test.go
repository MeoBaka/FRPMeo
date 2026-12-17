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

package proxy

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/config/types"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/server/controller"
	"github.com/fatedier/frp/server/ports"
)

var udpRelayConfigs = map[string]func(remotePort int) v1.ProxyConfigurer{
	"udp": func(remotePort int) v1.ProxyConfigurer {
		return &v1.UDPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p", Type: "udp"}, RemotePort: remotePort}
	},
	"pe": func(remotePort int) v1.ProxyConfigurer {
		return &v1.PEProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p", Type: "pe"}, RemotePort: remotePort}
	},
	"tcp+udp": func(remotePort int) v1.ProxyConfigurer {
		return &v1.TCPUDPProxyConfig{ProxyBaseConfig: v1.ProxyBaseConfig{Name: "p", Type: "tcp+udp"}, RemotePort: remotePort}
	},
}

func newUDPRelayForTest(t *testing.T, cfg v1.ProxyConfigurer, getWorkConn GetWorkConnFn) (Proxy, *controller.ResourceController) {
	t.Helper()
	return newUDPRelayWithCodecForTest(t, cfg, "", getWorkConn)
}

func newUDPRelayWithCodecForTest(
	t *testing.T, cfg v1.ProxyConfigurer, udpPacketCodec string, getWorkConn GetWorkConnFn,
) (Proxy, *controller.ResourceController) {
	t.Helper()
	limited, err := types.NewBandwidthQuantity("10MB")
	require.NoError(t, err)
	rc := &controller.ResourceController{
		TCPPortManager: ports.NewManager("tcp", "127.0.0.1", nil),
		UDPPortManager: ports.NewManager("udp", "127.0.0.1", nil),
	}
	pxy, err := NewProxy(context.Background(), &Options{
		LoginMsg:           &msg.Login{},
		ResourceController: rc,
		GetWorkConnFn:      getWorkConn,
		Configurer:         cfg,
		ServerCfg:          &v1.ServerConfig{ProxyBindAddr: "127.0.0.1", UDPPacketSize: 1500, MaxBandwidthPerProxy: limited},
		WireProtocol:       wire.ProtocolV2,
		UDPPacketCodec:     udpPacketCodec,
	})
	require.NoError(t, err)
	return pxy, rc
}

func requireWorkConnClosed(t *testing.T, frpcSide net.Conn) {
	t.Helper()
	_ = frpcSide.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err := frpcSide.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "work connection stayed open after the proxy closed")
}

// With a bandwidth limit the udp relay wraps its work connection. Closing the
// proxy has to reach through the wrapper: one that only closes itself leaves
// the work connection open until frpc gives up on it.
func TestUDPRelayClosesLimitedWorkConn(t *testing.T) {
	for name, cfg := range udpRelayConfigs {
		t.Run(name, func(t *testing.T) {
			frpcSide, frpsSide := net.Pipe()
			defer frpcSide.Close()

			handed := make(chan struct{}, 1)
			handed <- struct{}{}
			pxy, _ := newUDPRelayForTest(t, cfg(0), func() (*WorkConn, error) {
				select {
				case <-handed:
					return NewWorkConn(msg.NewConn(frpsSide, msg.NewV2ReadWriter(frpsSide))), nil
				default:
					return nil, net.ErrClosed
				}
			})
			_, err := pxy.Run()
			require.NoError(t, err)

			rw := msg.NewV2ReadWriter(frpcSide)
			_ = frpcSide.SetDeadline(time.Now().Add(5 * time.Second))
			var start msg.StartWorkConn
			require.NoError(t, rw.ReadMsgInto(&start))
			// Once frps has read a ping, the relay holds the work connection.
			require.NoError(t, rw.WriteMsg(&msg.Ping{}))

			pxy.Close()
			requireWorkConnClosed(t, frpcSide)
		})
	}
}

// A work connection that arrives after the proxy closed belongs to nobody, so
// the relay has to close it itself.
func TestUDPRelayClosesWorkConnArrivingAfterClose(t *testing.T) {
	for name, cfg := range udpRelayConfigs {
		t.Run(name, func(t *testing.T) {
			frpcSide, frpsSide := net.Pipe()
			defer frpcSide.Close()

			asked := make(chan struct{})
			closed := make(chan struct{})
			pxy, _ := newUDPRelayForTest(t, cfg(0), func() (*WorkConn, error) {
				close(asked)
				<-closed
				return NewWorkConn(msg.NewConn(frpsSide, msg.NewV2ReadWriter(frpsSide))), nil
			})
			_, err := pxy.Run()
			require.NoError(t, err)

			select {
			case <-asked:
			case <-time.After(5 * time.Second):
				t.Fatal("the relay never asked for a work connection")
			}
			pxy.Close()
			close(closed)

			_ = frpcSide.SetDeadline(time.Now().Add(5 * time.Second))
			var start msg.StartWorkConn
			require.NoError(t, msg.NewV2ReadWriter(frpcSide).ReadMsgInto(&start))
			requireWorkConnClosed(t, frpcSide)
		})
	}
}

// Close runs twice: once for the control and once when the udp reader stops.
// The second must not free a port another proxy took in between.
func TestUDPRelayReleasesPortOnce(t *testing.T) {
	for name, cfg := range udpRelayConfigs {
		t.Run(name, func(t *testing.T) {
			pxy, rc := newUDPRelayForTest(t, cfg(0), func() (*WorkConn, error) { return nil, net.ErrClosed })
			remoteAddr, err := pxy.Run()
			require.NoError(t, err)
			_, portStr, err := net.SplitHostPort(remoteAddr)
			require.NoError(t, err)
			port, err := strconv.Atoi(portStr)
			require.NoError(t, err)

			pxy.Close()
			_, err = rc.UDPPortManager.Acquire("next", port)
			require.NoError(t, err)
			pxy.Close()
			_, err = rc.UDPPortManager.Acquire("third", port)
			require.ErrorIs(t, err, ports.ErrPortAlreadyUsed)
		})
	}
}

// The udp half can fail to bind after the tcp half is already listening. The
// proxy was never registered, so nothing else will close that listener.
func TestTCPUDPProxyClosesTCPListenerWhenUDPFails(t *testing.T) {
	busy, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer busy.Close()
	port := busy.LocalAddr().(*net.UDPAddr).Port

	pxy, rc := newUDPRelayForTest(t, udpRelayConfigs["tcp+udp"](port), func() (*WorkConn, error) { return nil, net.ErrClosed })
	// Probes another address, so the port looks free until the proxy binds it.
	rc.UDPPortManager = ports.NewManager("udp", "127.0.0.2", nil)
	_, err = pxy.Run()
	require.Error(t, err)

	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	require.NoError(t, err, "the tcp listener was left open")
	ln.Close()
}

// Every relay that frpc reads with the negotiated packet codec has to speak it
// as well, and keep to json for an frpc that never offered another.
func TestUDPRelayUsesNegotiatedPacketCodec(t *testing.T) {
	for name, cfg := range udpRelayConfigs {
		for codec, wantType := range map[string]uint16{
			"":                        msg.V2TypeUDPPacket,
			wire.UDPPacketCodecBinary: msg.V2TypeUDPPacketBinary,
		} {
			t.Run(name+"/"+codec, func(t *testing.T) {
				frpcSide, frpsSide := net.Pipe()
				defer frpcSide.Close()

				handed := make(chan struct{}, 1)
				handed <- struct{}{}
				pxy, _ := newUDPRelayWithCodecForTest(t, cfg(0), codec, func() (*WorkConn, error) {
					select {
					case <-handed:
						return NewWorkConn(msg.NewConn(frpsSide, msg.NewV2ReadWriter(frpsSide))), nil
					default:
						return nil, net.ErrClosed
					}
				})
				remoteAddr, err := pxy.Run()
				require.NoError(t, err)
				defer pxy.Close()

				_ = frpcSide.SetDeadline(time.Now().Add(5 * time.Second))
				var start msg.StartWorkConn
				require.NoError(t, msg.NewV2ReadWriter(frpcSide).ReadMsgInto(&start))

				user, err := net.Dial("udp", "127.0.0.1"+remoteAddr)
				require.NoError(t, err)
				defer user.Close()
				_, err = user.Write([]byte("ping"))
				require.NoError(t, err)

				frame, err := wire.NewConn(frpcSide).ReadFrame()
				require.NoError(t, err)
				require.Equal(t, wantType, binary.BigEndian.Uint16(frame.Payload[:2]))

				rw, err := msg.NewUDPPacketReadWriter(frpcSide, wire.ProtocolV2, codec)
				require.NoError(t, err)
				require.NoError(t, rw.WriteMsg(&msg.UDPPacket{
					Content:    []byte("pong"),
					RemoteAddr: user.LocalAddr().(*net.UDPAddr),
				}))
				buf := make([]byte, 16)
				_ = user.SetReadDeadline(time.Now().Add(5 * time.Second))
				n, err := user.Read(buf)
				require.NoError(t, err)
				require.Equal(t, "pong", string(buf[:n]))
			})
		}
	}
}
