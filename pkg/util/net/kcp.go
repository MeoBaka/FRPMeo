// Copyright 2017 fatedier, fatedier@gmail.com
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
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"net"
	"sync"

	kcp "github.com/xtaci/kcp-go/v5"
)

var ErrKCPListenerClosed = errors.New("kcp listener closed")

type KCPListener struct {
	listener net.Listener
	acceptCh chan net.Conn
	done     chan struct{}

	closeOnce sync.Once
}

// ListenKcp starts a KCP listener on address. windowSize sets the KCP send/receive
// window (number of packets); it must be in [1, 4096].
// The listener uses no KCP-level block cipher; callers that need wire-level
// encryption should ensure TLS covers the outer transport.
func ListenKcp(address string, windowSize int) (l *KCPListener, err error) {
	listener, err := kcp.ListenWithOptions(address, nil, 10, 3)
	if err != nil {
		return l, err
	}
	_ = listener.SetReadBuffer(4194304)
	_ = listener.SetWriteBuffer(4194304)

	l = &KCPListener{
		listener: listener,
		acceptCh: make(chan net.Conn),
		done:     make(chan struct{}),
	}

	go func() {
		for {
			conn, err := listener.AcceptKCP()
			if err != nil {
				select {
				case <-l.done:
					return
				default:
					continue
				}
			}
			conn.SetStreamMode(true)
			conn.SetWriteDelay(true)
			conn.SetNoDelay(1, 20, 2, 1)
			conn.SetMtu(1350)
			conn.SetWindowSize(windowSize, windowSize)
			conn.SetACKNoDelay(false)

			select {
			case <-l.done:
				conn.Close()
				return
			case l.acceptCh <- conn:
				// A ready handoff may win when Close races with it. Once delivered,
				// the connection is owned by the caller of Accept.
			}
		}
	}()
	return l, err
}

func (l *KCPListener) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, ErrKCPListenerClosed
	default:
	}
	select {
	case <-l.done:
		return nil, ErrKCPListenerClosed
	case conn := <-l.acceptCh:
		return conn, nil
	}
}

func (l *KCPListener) Close() error {
	l.closeOnce.Do(func() {
		close(l.done)
		l.listener.Close()
	})
	return nil
}

func (l *KCPListener) Addr() net.Addr {
	return l.listener.Addr()
}

// kcpBlockCryptFromSecret derives a 32-byte key from secretKey via
// HKDF-SHA-256 and returns an AES-256-GCM BlockCrypt for KCP P2P tunnels.
// AES-GCM provides both confidentiality and packet integrity (MAC), so a
// passive observer cannot read the traffic and an active attacker cannot
// inject or replay KCP packets undetected.
func kcpBlockCryptFromSecret(secretKey string) (kcp.BlockCrypt, error) {
	key, err := hkdf.Key(sha256.New, []byte(secretKey), []byte("frp-xtcp-kcp-block-v1"), "", 32)
	if err != nil {
		return nil, err
	}
	return kcp.NewAESGCMCrypt(key)
}

// NewKCPConnFromUDP wraps an existing UDP conn as a KCP P2P connection.
// windowSize sets the KCP send/receive window (number of packets; must be in
// [1, 4096]). secretKey, when non-empty, enables AES-256-GCM packet
// encryption at the KCP layer so that traffic is confidential and
// tamper-evident on the wire even before any application-layer encryption.
func NewKCPConnFromUDP(conn *net.UDPConn, connected bool, raddr string, windowSize int, secretKey string) (net.Conn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", raddr)
	if err != nil {
		return nil, err
	}
	var pConn net.PacketConn = conn
	if connected {
		pConn = &ConnectedUDPConn{conn}
	}

	var block kcp.BlockCrypt
	if secretKey != "" {
		block, err = kcpBlockCryptFromSecret(secretKey)
		if err != nil {
			return nil, err
		}
	}

	kcpConn, err := kcp.NewConn3(1, udpAddr, block, 10, 3, pConn)
	if err != nil {
		return nil, err
	}
	kcpConn.SetStreamMode(true)
	kcpConn.SetWriteDelay(true)
	kcpConn.SetNoDelay(1, 20, 2, 1)
	kcpConn.SetMtu(1350)
	kcpConn.SetWindowSize(windowSize, windowSize)
	kcpConn.SetACKNoDelay(false)
	return kcpConn, nil
}
