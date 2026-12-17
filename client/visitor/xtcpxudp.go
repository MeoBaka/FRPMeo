// Copyright 2025 The frp Authors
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

package visitor

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	liberrors "github.com/fatedier/golib/errors"
	libio "github.com/fatedier/golib/io"
	"golang.org/x/time/rate"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/naming"
	"github.com/fatedier/frp/pkg/nathole"
	"github.com/fatedier/frp/pkg/proto/udp"
	netpkg "github.com/fatedier/frp/pkg/util/net"
	"github.com/fatedier/frp/pkg/util/util"
	"github.com/fatedier/frp/pkg/util/xlog"
)

// Stream tags carried as the first byte of every tunnel stream so the provider
// can route it to the TCP or UDP local service. Both ends of the combined proxy
// are new code, so this framing is private to xtcpxudp and does not affect xtcp.
const (
	xtcpxudpStreamTagTCP byte = 0x01
	xtcpxudpStreamTagUDP byte = 0x02
)

// XTCPXUDPVisitor carries BOTH TCP and UDP to a provider over a SINGLE
// hole-punched tunnel. It binds a local TCP listener and a local UDP listener on
// the same BindAddr:BindPort; each TCP connection and the UDP packet channel ride
// their own tagged stream on the shared quic/kcp session.
type XTCPXUDPVisitor struct {
	*BaseVisitor

	session       TunnelSession
	startTunnelCh chan struct{}
	retryLimiter  *rate.Limiter
	cancel        context.CancelFunc

	// UDP local edge
	checkCloseCh chan struct{}
	udpConn      *net.UDPConn
	readCh       chan *msg.UDPPacket
	sendCh       chan *msg.UDPPacket
	// tunnelOpened tells the UDP side that a tunnel opened since it last looked.
	tunnelOpened atomic.Bool

	closeOnce sync.Once

	cfg *v1.XTCPXUDPVisitorConfig
}

func (sv *XTCPXUDPVisitor) Run() (err error) {
	sv.ctx, sv.cancel = context.WithCancel(sv.ctx)

	if sv.cfg.Protocol == "kcp" {
		sv.session = NewKCPTunnelSession(sv.clientCfg.Transport.KCPWindow, sv.cfg.SecretKey)
	} else {
		sv.session = NewQUICTunnelSession(sv.clientCfg, sv.cfg.SecretKey)
	}

	xl := xlog.FromContextSafe(sv.ctx)
	if sv.cfg.BindPort > 0 {
		// local TCP listener
		sv.l, err = netpkg.ListenTCP(net.JoinHostPort(sv.cfg.BindAddr, strconv.Itoa(sv.cfg.BindPort)))
		if err != nil {
			return
		}
		go sv.acceptLoop(sv.l, "xtcpxudp tcp local", sv.handleTCPConn)

		// local UDP listener (same addr:port)
		var addr *net.UDPAddr
		addr, err = net.ResolveUDPAddr("udp", net.JoinHostPort(sv.cfg.BindAddr, strconv.Itoa(sv.cfg.BindPort)))
		if err != nil {
			return fmt.Errorf("xtcpxudp ResolveUDPAddr error: %v", err)
		}
		sv.udpConn, err = net.ListenUDP("udp", addr)
		if err != nil {
			return fmt.Errorf("xtcpxudp listen udp port %s error: %v", addr.String(), err)
		}
		sv.sendCh = make(chan *msg.UDPPacket, 1024)
		sv.readCh = make(chan *msg.UDPPacket, 1024)
		go sv.udpDispatcher()
		go udp.ForwardUserConn(sv.udpConn, sv.readCh, sv.sendCh, int(sv.clientCfg.UDPPacketSize), nil, nil)

		xl.Infof("xtcpxudp start to work, listen on %s (tcp+udp)", addr)
	}

	// TCP connections redirected from other visitors / plugins
	go sv.acceptLoop(sv.internalLn, "xtcpxudp internal", sv.handleTCPConn)

	go sv.processTunnelStartEvents()
	if sv.cfg.KeepTunnelOpen {
		sv.retryLimiter = rate.NewLimiter(rate.Every(time.Hour/time.Duration(sv.cfg.MaxRetriesAnHour)), sv.cfg.MaxRetriesAnHour)
		go sv.keepTunnelOpenWorker()
	}

	if sv.plugin != nil {
		sv.plugin.Start()
	}
	return
}

func (sv *XTCPXUDPVisitor) Close() {
	// closeOnce makes Close idempotent: on frps loss the control closes the
	// visitor manager, and the reconnect path may close it again — a plain
	// close(readCh) would panic on the second call.
	sv.closeOnce.Do(func() {
		sv.mu.Lock()
		defer sv.mu.Unlock()

		if sv.checkCloseCh != nil {
			close(sv.checkCloseCh)
		}
		sv.BaseVisitor.Close()
		if sv.cancel != nil {
			sv.cancel()
		}
		if sv.session != nil {
			sv.session.Close()
		}
		if sv.udpConn != nil {
			sv.udpConn.Close()
		}
		if sv.readCh != nil {
			close(sv.readCh)
		}
		if sv.sendCh != nil {
			close(sv.sendCh)
		}
	})
}

// ---------------- TCP path (tag 0x01) ----------------

func (sv *XTCPXUDPVisitor) handleTCPConn(userConn net.Conn) {
	xl := xlog.FromContextSafe(sv.ctx)
	defer userConn.Close()

	// Try P2P first, bounded by FallbackTimeoutMs; if the hole-punched tunnel is
	// not ready in time, fall back to the frps relay for this connection.
	ctx := sv.ctx
	if sv.cfg.FallbackTimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(sv.cfg.FallbackTimeoutMs)*time.Millisecond)
		defer cancel()
	}
	tunnelConn, err := sv.openTunnel(ctx)
	if err != nil {
		xl.Debugf("open tunnel failed (%v), falling back to relay for this tcp conn", err)
		sv.relayTCPConn(userConn)
		return
	}
	// tag this stream as TCP before any encryption wrapping
	if _, err := tunnelConn.Write([]byte{xtcpxudpStreamTagTCP}); err != nil {
		xl.Errorf("write tcp stream tag error: %v", err)
		tunnelConn.Close()
		return
	}

	muxConnRWCloser, recycleFn, err := wrapVisitorConn(tunnelConn, sv.cfg.GetBaseConfig())
	if err != nil {
		xl.Errorf("%v", err)
		tunnelConn.Close()
		return
	}
	defer recycleFn()

	_, _, errs := libio.Join(userConn, muxConnRWCloser)
	xl.Debugf("join connections closed")
	if len(errs) > 0 {
		xl.Tracef("join connections errors: %v", errs)
	}
}

// relayTCPConn bridges userConn to the provider through the frps relay (the
// stcp+sudp fallback path), tagging the stream as TCP so the provider routes it
// to the local TCP service. Used when hole punching fails.
func (sv *XTCPXUDPVisitor) relayTCPConn(userConn net.Conn) {
	xl := xlog.FromContextSafe(sv.ctx)
	visitorConn, recycleFn, err := sv.dialRelayStream(sv.cfg.GetBaseConfig(), xtcpxudpStreamTagTCP)
	if err != nil {
		xl.Warnf("relay fallback for tcp error: %v", err)
		return
	}
	defer recycleFn()

	libio.Join(userConn, visitorConn)
}

// ---------------- UDP path (tag 0x02) ----------------

// udpDispatcher hands every packet from the local port to the stream its flow is
// on. There is one stream at a time, except after the tunnel opens while packets
// already go through frps: then new flows take the tunnel and the others stay on
// the relay until they are quiet.
func (sv *XTCPXUDPVisitor) udpDispatcher() {
	xl := xlog.FromContextSafe(sv.ctx)

	var current, draining *udpPath
	defer func() {
		current.close()
		draining.close()
	}()
	ticker := time.NewTicker(udpDrainInterval)
	defer ticker.Stop()

	for {
		var packet *msg.UDPPacket
		select {
		case packet = <-sv.sendCh:
			if packet == nil {
				return
			}
		case <-ticker.C:
			current.forgetIdleFlows()
			if draining != nil && draining.forgetIdleFlows() == 0 {
				xl.Debugf("xtcpxudp udp relay has no flows left")
				draining.close()
				draining = nil
			}
			continue
		case <-sv.checkCloseCh:
			return
		}

		if draining.isClosed() {
			draining = nil
		}
		if current.isClosed() {
			if current = draining; current != nil {
				// The tunnel is gone and the relay is still there. Ask for a new hole.
				draining = nil
				sv.requestTunnel()
			}
		}
		if current == nil {
			path, err := sv.openUDPPath()
			if err != nil {
				xl.Warnf("open xtcpxudp udp tunnel connection error: %v", err)
				continue
			}
			current = path
		}
		if current.relayed && sv.tunnelOpened.Swap(false) {
			if tunnel, err := sv.openTunnelUDPPath(); err != nil {
				xl.Debugf("udp stays on the relay: %v", err)
			} else {
				xl.Infof("xtcpxudp udp moves from the relay to the tunnel")
				current, draining = tunnel, current
			}
		}

		if draining != nil && draining.hasFlow(packet.RemoteAddr) {
			draining.send(packet)
		} else {
			current.send(packet)
		}
	}
}

// openUDPPath opens a stream for UDP, through the tunnel if it is ready within
// FallbackTimeoutMs and through frps otherwise.
func (sv *XTCPXUDPVisitor) openUDPPath() (*udpPath, error) {
	ctx := sv.ctx
	if sv.cfg.FallbackTimeoutMs > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(sv.cfg.FallbackTimeoutMs)*time.Millisecond)
		defer cancel()
	}
	tunnelConn, err := sv.openTunnel(ctx)
	if err == nil {
		var path *udpPath
		if path, err = sv.newTunnelUDPPath(tunnelConn); err == nil {
			return path, nil
		}
	}
	xlog.FromContextSafe(sv.ctx).Debugf("open tunnel failed (%v), falling back to relay for udp", err)

	conn, recycleFn, err := sv.dialRelayStream(sv.cfg.GetBaseConfig(), xtcpxudpStreamTagUDP)
	if err != nil {
		return nil, err
	}
	return sv.newUDPPath(conn, recycleFn, true), nil
}

// openTunnelUDPPath opens a stream through the tunnel that is there, without
// asking for one.
func (sv *XTCPXUDPVisitor) openTunnelUDPPath() (*udpPath, error) {
	ctx, cancel := context.WithTimeout(sv.ctx, time.Second)
	defer cancel()
	tunnelConn, err := sv.session.OpenConn(ctx)
	if err != nil {
		return nil, err
	}
	return sv.newTunnelUDPPath(tunnelConn)
}

func (sv *XTCPXUDPVisitor) newTunnelUDPPath(tunnelConn net.Conn) (*udpPath, error) {
	// tag this stream as UDP before any encryption wrapping
	if _, err := tunnelConn.Write([]byte{xtcpxudpStreamTagUDP}); err != nil {
		tunnelConn.Close()
		return nil, err
	}
	rwc, recycleFn, err := wrapVisitorConn(tunnelConn, sv.cfg.GetBaseConfig())
	if err != nil {
		tunnelConn.Close()
		return nil, err
	}
	return sv.newUDPPath(netpkg.WrapReadWriteCloserToConn(rwc, tunnelConn), recycleFn, false), nil
}

const (
	// udpFlowIdle is how long a flow has to be quiet before it may change streams.
	// The provider talks to the local service from one socket per flow and stream,
	// and drops it after the same time (udp.Forwarder). A flow that moved sooner
	// would reach the service from another port, which a game server takes for
	// somebody else.
	udpFlowIdle      = 30 * time.Second
	udpDrainInterval = 5 * time.Second
)

// udpPath is an open stream to the provider's UDP service. The methods the
// dispatcher calls on a path it may not have accept nil.
type udpPath struct {
	conn    *msg.Conn
	relayed bool

	sendCh    chan *msg.UDPPacket
	closed    chan struct{}
	closeOnce sync.Once

	// flows holds when each user address last sent or received a packet. Only a
	// relayed path can be left for another one, so only that keeps track.
	mu    sync.Mutex
	flows map[netip.AddrPort]time.Time
}

func (sv *XTCPXUDPVisitor) newUDPPath(conn net.Conn, recycleFn func(), relayed bool) *udpPath {
	xl := xlog.FromContextSafe(sv.ctx)
	xl.Debugf("starting xtcpxudp udp proxy worker, relayed: %t", relayed)
	path := &udpPath{
		conn:    msg.NewConn(conn, msg.NewReadWriter(conn, sv.clientCfg.Transport.WireProtocol)),
		relayed: relayed,
		sendCh:  make(chan *msg.UDPPacket, 1024),
		closed:  make(chan struct{}),
		flows:   make(map[netip.AddrPort]time.Time),
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		defer path.close()
		if err := path.readTo(sv.readCh); err != nil {
			xl.Debugf("read from workconn for user udp conn error: %v", err)
		}
	})
	wg.Go(func() {
		defer path.close()
		path.writeLoop()
	})
	go func() {
		wg.Wait()
		recycleFn()
		xl.Infof("xtcpxudp udp worker is closed")
	}()
	return path
}

func (p *udpPath) readTo(readCh chan<- *msg.UDPPacket) error {
	for {
		_ = p.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		rawMsg, err := p.conn.ReadMsg()
		if err != nil {
			return err
		}
		packet, ok := rawMsg.(*msg.UDPPacket)
		if !ok {
			continue // a ping that keeps the stream alive
		}
		p.touch(packet.RemoteAddr)
		if err := liberrors.PanicToError(func() {
			readCh <- packet
		}); err != nil {
			return err
		}
	}
}

func (p *udpPath) writeLoop() {
	for {
		select {
		case packet := <-p.sendCh:
			if err := p.conn.WriteMsg(packet); err != nil {
				return
			}
		case <-p.closed:
			return
		}
	}
}

// send queues a packet and drops it when the stream cannot keep up, so that one
// stream does not hold up the other.
func (p *udpPath) send(packet *msg.UDPPacket) {
	p.touch(packet.RemoteAddr)
	select {
	case p.sendCh <- packet:
	default:
	}
}

func (p *udpPath) close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		close(p.closed)
		p.conn.Close()
	})
}

func (p *udpPath) isClosed() bool {
	if p == nil {
		return true
	}
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

func udpFlowKey(addr *net.UDPAddr) netip.AddrPort {
	key := addr.AddrPort()
	return netip.AddrPortFrom(key.Addr().Unmap().WithZone(""), key.Port())
}

func (p *udpPath) touch(addr *net.UDPAddr) {
	if !p.relayed || addr == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.flows[udpFlowKey(addr)] = time.Now()
}

func (p *udpPath) hasFlow(addr *net.UDPAddr) bool {
	if addr == nil {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	last, ok := p.flows[udpFlowKey(addr)]
	return ok && time.Since(last) < udpFlowIdle
}

// forgetIdleFlows returns how many flows are left.
func (p *udpPath) forgetIdleFlows() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	maps.DeleteFunc(p.flows, func(_ netip.AddrPort, last time.Time) bool {
		return time.Since(last) >= udpFlowIdle
	})
	return len(p.flows)
}

// ---------------- shared hole-punch / tunnel session (mirrors xtcp/xudp) ----------------

func (sv *XTCPXUDPVisitor) processTunnelStartEvents() {
	for {
		select {
		case <-sv.ctx.Done():
			return
		case <-sv.startTunnelCh:
			start := time.Now()
			sv.makeNatHole()
			duration := time.Since(start)
			if duration < 10*time.Second {
				time.Sleep(10*time.Second - duration)
			}
		}
	}
}

func (sv *XTCPXUDPVisitor) keepTunnelOpenWorker() {
	xl := xlog.FromContextSafe(sv.ctx)
	ticker := time.NewTicker(time.Duration(sv.cfg.MinRetryInterval) * time.Second)
	defer ticker.Stop()

	sv.startTunnelCh <- struct{}{}
	for {
		select {
		case <-sv.ctx.Done():
			return
		case <-ticker.C:
			xl.Debugf("keepTunnelOpenWorker try to check tunnel...")
			conn, err := sv.getTunnelConn(sv.ctx)
			if err != nil {
				xl.Warnf("keepTunnelOpenWorker get tunnel connection error: %v", err)
				_ = sv.retryLimiter.Wait(sv.ctx)
				continue
			}
			xl.Debugf("keepTunnelOpenWorker check success")
			if conn != nil {
				conn.Close()
			}
		}
	}
}

func (sv *XTCPXUDPVisitor) openTunnel(ctx context.Context) (conn net.Conn, err error) {
	xl := xlog.FromContextSafe(sv.ctx)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()

	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-sv.ctx.Done():
			return nil, sv.ctx.Err()
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("open tunnel timeout")
			}
			return nil, ctx.Err()
		case <-timer.C:
			conn, err = sv.getTunnelConn(ctx)
			if err != nil {
				if !errors.Is(err, ErrNoTunnelSession) {
					xl.Warnf("get tunnel connection error: %v", err)
				}
				timer.Reset(500 * time.Millisecond)
				continue
			}
			return conn, nil
		}
	}
}

func (sv *XTCPXUDPVisitor) getTunnelConn(ctx context.Context) (net.Conn, error) {
	conn, err := sv.session.OpenConn(ctx)
	if err == nil {
		return conn, nil
	}
	sv.session.Close()
	sv.requestTunnel()
	return nil, err
}

// requestTunnel starts punching a hole unless that is already going on.
func (sv *XTCPXUDPVisitor) requestTunnel() {
	select {
	case sv.startTunnelCh <- struct{}{}:
	default:
	}
}

func (sv *XTCPXUDPVisitor) makeNatHole() {
	xl := xlog.FromContextSafe(sv.ctx)
	targetProxyName := naming.BuildTargetServerProxyName(sv.clientCfg.User, sv.cfg.ServerUser, sv.cfg.ServerName)
	xl.Tracef("makeNatHole start")
	if err := nathole.PreCheck(sv.ctx, sv.helper.MsgTransporter(), targetProxyName, 5*time.Second); err != nil {
		xl.Warnf("nathole precheck error: %v", err)
		return
	}

	xl.Tracef("nathole prepare start")
	var opts nathole.PrepareOptions
	if sv.cfg.NatTraversal != nil && sv.cfg.NatTraversal.DisableAssistedAddrs {
		opts.DisableAssistedAddrs = true
	}

	prepareResult, err := nathole.Prepare([]string{sv.clientCfg.NatHoleSTUNServer}, opts)
	if err != nil {
		xl.Warnf("nathole prepare error: %v", err)
		return
	}
	xl.Infof("nathole prepare success, nat type: %s, behavior: %s, addresses: %v, assistedAddresses: %v",
		prepareResult.NatType, prepareResult.Behavior, prepareResult.Addrs, prepareResult.AssistedAddrs)

	listenConn := prepareResult.ListenConn

	now := time.Now().Unix()
	transactionID := nathole.NewTransactionID()
	natHoleVisitorMsg := &msg.NatHoleVisitor{
		TransactionID: transactionID,
		ProxyName:     targetProxyName,
		Protocol:      sv.cfg.Protocol,
		SignKey:       util.GetAuthKey(sv.cfg.SecretKey, now),
		Timestamp:     now,
		MappedAddrs:   prepareResult.Addrs,
		AssistedAddrs: prepareResult.AssistedAddrs,
	}

	xl.Tracef("nathole exchange info start")
	natHoleRespMsg, err := nathole.ExchangeInfo(sv.ctx, sv.helper.MsgTransporter(), transactionID, natHoleVisitorMsg, 5*time.Second)
	if err != nil {
		listenConn.Close()
		xl.Warnf("nathole exchange info error: %v", err)
		return
	}

	xl.Infof("get natHoleRespMsg, sid [%s], protocol [%s], candidate address %v, assisted address %v, detectBehavior: %+v",
		natHoleRespMsg.Sid, natHoleRespMsg.Protocol, natHoleRespMsg.CandidateAddrs,
		natHoleRespMsg.AssistedAddrs, natHoleRespMsg.DetectBehavior)

	newListenConn, raddr, err := nathole.MakeHole(sv.ctx, listenConn, natHoleRespMsg, []byte(sv.cfg.SecretKey))
	if err != nil {
		listenConn.Close()
		xl.Warnf("make hole error: %v", err)
		return
	}
	listenConn = newListenConn
	xl.Infof("establishing nat hole connection successful, sid [%s], remoteAddr [%s]", natHoleRespMsg.Sid, raddr)

	if err := sv.session.Init(listenConn, raddr); err != nil {
		listenConn.Close()
		xl.Warnf("init tunnel session error: %v", err)
		return
	}
	sv.tunnelOpened.Store(true)
}
