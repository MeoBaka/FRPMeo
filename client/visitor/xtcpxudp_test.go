package visitor

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/udp"
	"github.com/fatedier/frp/pkg/proto/wire"
	"github.com/fatedier/frp/pkg/transport"
	"github.com/fatedier/frp/pkg/vnet"
)

// fakeProvider answers every UDP packet with the name of the way it came, and
// stands in for the hole punched tunnel as well as for frps.
type fakeProvider struct {
	t    *testing.T
	mu   sync.Mutex
	open bool
	ends map[string][]net.Conn
}

func (p *fakeProvider) stream(via string) net.Conn {
	visitorEnd, providerEnd := net.Pipe()
	p.mu.Lock()
	p.ends[via] = append(p.ends[via], providerEnd)
	p.mu.Unlock()
	return visitorEnd
}

func (p *fakeProvider) streams(via string) []net.Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.ends[via]
}

func (p *fakeProvider) serveUDP(conn net.Conn, via string) {
	defer conn.Close()
	tag := make([]byte, 1)
	if _, err := io.ReadFull(conn, tag); err != nil {
		return
	}
	if tag[0] != xtcpxudpStreamTagUDP {
		p.t.Errorf("stream tag %d, want udp", tag[0])
		return
	}
	rw := msg.NewReadWriter(conn, wire.ProtocolV2)
	for {
		var packet msg.UDPPacket
		if err := rw.ReadMsgInto(&packet); err != nil {
			return
		}
		if err := rw.WriteMsg(udp.NewUDPPacket([]byte(via), nil, packet.RemoteAddr)); err != nil {
			return
		}
	}
}

// TunnelSession
func (p *fakeProvider) Init(*net.UDPConn, *net.UDPAddr) error { return nil }
func (p *fakeProvider) Close()                                {}
func (p *fakeProvider) OpenConn(context.Context) (net.Conn, error) {
	p.mu.Lock()
	open := p.open
	p.mu.Unlock()
	if !open {
		return nil, ErrNoTunnelSession
	}
	conn := p.stream("tunnel")
	ends := p.streams("tunnel")
	go p.serveUDP(ends[len(ends)-1], "tunnel")
	return conn, nil
}

func (p *fakeProvider) setOpen(open bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.open = open
}

// Helper
func (p *fakeProvider) ConnectServer() (*msg.Conn, error) {
	conn := p.stream("relay")
	ends := p.streams("relay")
	frps := ends[len(ends)-1]
	go func() {
		rw := msg.NewReadWriter(frps, wire.ProtocolV2)
		var hello msg.NewVisitorConn
		if rw.ReadMsgInto(&hello) != nil || rw.WriteMsg(&msg.NewVisitorConnResp{ProxyName: hello.ProxyName}) != nil {
			return
		}
		p.serveUDP(frps, "relay")
	}()
	return msg.NewConn(conn, msg.NewReadWriter(conn, wire.ProtocolV2)), nil
}
func (p *fakeProvider) TransferConn(string, net.Conn) error          { return nil }
func (p *fakeProvider) MsgTransporter() transport.MessageTransporter { return nil }
func (p *fakeProvider) VNetController() *vnet.Controller             { return nil }
func (p *fakeProvider) RunID() string                                { return "run" }

type udpVisitorTest struct {
	*fakeProvider
	sv *XTCPXUDPVisitor
}

func startUDPVisitor(t *testing.T) *udpVisitorTest {
	t.Helper()
	p := &fakeProvider{t: t, ends: make(map[string][]net.Conn)}
	clientCfg := &v1.ClientCommonConfig{}
	clientCfg.Transport.WireProtocol = wire.ProtocolV2
	cfg := &v1.XTCPXUDPVisitorConfig{FallbackTimeoutMs: 1000}
	cfg.ServerName = "x"
	ctx, cancel := context.WithCancel(t.Context())
	sv := &XTCPXUDPVisitor{
		BaseVisitor:   &BaseVisitor{clientCfg: clientCfg, helper: p, ctx: ctx},
		session:       p,
		cancel:        cancel,
		startTunnelCh: make(chan struct{}, 1),
		checkCloseCh:  make(chan struct{}),
		readCh:        make(chan *msg.UDPPacket, 16),
		sendCh:        make(chan *msg.UDPPacket, 16),
		cfg:           cfg,
	}
	go sv.udpDispatcher()
	t.Cleanup(sv.Close)
	return &udpVisitorTest{fakeProvider: p, sv: sv}
}

// way sends a packet from a user port and returns how it got to the provider.
func (v *udpVisitorTest) way(port int) string {
	v.t.Helper()
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port}
	v.sv.sendCh <- udp.NewUDPPacket([]byte("hi"), nil, addr)
	select {
	case reply := <-v.sv.readCh:
		require.Equal(v.t, port, reply.RemoteAddr.Port)
		content, err := udp.GetContent(reply)
		require.NoError(v.t, err)
		return string(content)
	case <-time.After(10 * time.Second):
		v.t.Fatal("the packet was not answered")
		return ""
	}
}

func (v *udpVisitorTest) punchHole() {
	v.setOpen(true)
	v.sv.tunnelOpened.Store(true)
}

func requireEnded(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	_, err := conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.ErrClosedPipe, "the stream is still in use")
}

func TestUDPMovesFromRelayToTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := startUDPVisitor(t)
		const oldFlow, newFlow = 1001, 1002
		require.Equal(t, "relay", v.way(oldFlow), "there is no tunnel yet")

		v.punchHole()
		require.Equal(t, "tunnel", v.way(newFlow))
		// Moving a flow that is in use would change the port the local service
		// sees it coming from.
		for range 20 {
			time.Sleep(10 * time.Second)
			require.Equal(t, "relay", v.way(oldFlow))
			require.Equal(t, "tunnel", v.way(newFlow))
		}
		require.Len(t, v.streams("relay"), 1)

		time.Sleep(udpFlowIdle + udpDrainInterval)
		synctest.Wait()
		requireEnded(t, v.streams("relay")[0])
		require.Equal(t, "tunnel", v.way(oldFlow))
		require.Len(t, v.streams("relay"), 1)
		require.Len(t, v.streams("tunnel"), 1)
	})
}

// A flow that was quiet long enough moves even when others keep the relay open.
func TestUDPIdleFlowMovesWhileRelayIsInUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := startUDPVisitor(t)
		const busy, quiet = 1001, 1002
		require.Equal(t, "relay", v.way(busy))
		require.Equal(t, "relay", v.way(quiet))
		v.punchHole()
		for range 4 {
			time.Sleep(10 * time.Second)
			require.Equal(t, "relay", v.way(busy))
		}
		require.Equal(t, "tunnel", v.way(quiet))
	})
}

func TestUDPFallsBackWhenTunnelDies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := startUDPVisitor(t)
		const oldFlow, newFlow = 1001, 1002
		require.Equal(t, "relay", v.way(oldFlow))
		v.punchHole()
		require.Equal(t, "tunnel", v.way(newFlow))

		// The relay is still open: no reason to wait for another tunnel first.
		<-v.sv.startTunnelCh
		v.setOpen(false)
		_ = v.streams("tunnel")[0].Close()
		synctest.Wait()
		start := time.Now()
		require.Equal(t, "relay", v.way(newFlow))
		require.Equal(t, "relay", v.way(oldFlow))
		require.Zero(t, time.Since(start))
		require.Len(t, v.streams("relay"), 1)
		require.Len(t, v.sv.startTunnelCh, 1, "a new hole was asked for")

		v.punchHole()
		const laterFlow = 1003
		require.Equal(t, "tunnel", v.way(laterFlow))

		// Nothing is left: start over.
		v.setOpen(false)
		_ = v.streams("tunnel")[1].Close()
		_ = v.streams("relay")[0].Close()
		synctest.Wait()
		require.Equal(t, "relay", v.way(laterFlow))
		require.Len(t, v.streams("relay"), 2)
	})
}

func TestUDPVisitorCloseEndsStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v := startUDPVisitor(t)
		require.Equal(t, "relay", v.way(1001))
		v.punchHole()
		require.Equal(t, "tunnel", v.way(1002))
		v.sv.Close()
		synctest.Wait()
		requireEnded(t, v.streams("relay")[0])
		requireEnded(t, v.streams("tunnel")[0])
	})
}
