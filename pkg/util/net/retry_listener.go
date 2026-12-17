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
	"errors"
	"net"
	"sync"
	"time"

	"github.com/fatedier/frp/pkg/util/log"
)

const (
	minAcceptRetryDelay = 5 * time.Millisecond
	maxAcceptRetryDelay = time.Second
	// acceptErrorLogInterval keeps a machine that has run out of sockets from
	// also filling its log.
	acceptErrorLogInterval = 10 * time.Second
)

// ListenTCP listens on a TCP address. Accept on the result only ever fails
// because the listener was closed: see NewRetryListener.
func ListenTCP(address string) (net.Listener, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return NewRetryListener(l), nil
}

// NewRetryListener makes Accept wait out every error but the listener being
// closed.
//
// Accept loops end when Accept fails, so a moment without free file descriptors
// or socket buffers would leave the port open with nobody answering it until a
// restart. net.Error's Temporary cannot tell those errors apart: it knows EMFILE
// but not ENOBUFS or WSAENOBUFS, which is what Windows reports under load.
func NewRetryListener(l net.Listener) net.Listener {
	return &retryListener{Listener: l, done: make(chan struct{})}
}

type retryListener struct {
	net.Listener

	closeOnce sync.Once
	done      chan struct{}

	logMu   sync.Mutex
	lastLog time.Time
}

func (l *retryListener) Accept() (net.Conn, error) {
	delay := minAcceptRetryDelay
	for {
		c, err := l.Listener.Accept()
		if err == nil {
			return c, nil
		}
		if errors.Is(err, net.ErrClosed) {
			return nil, err
		}
		l.logRetry(err)

		timer := time.NewTimer(delay)
		select {
		case <-l.done:
			timer.Stop()
			return nil, net.ErrClosed
		case <-timer.C:
		}
		delay = min(delay*2, maxAcceptRetryDelay)
	}
}

func (l *retryListener) logRetry(err error) {
	l.logMu.Lock()
	defer l.logMu.Unlock()
	if now := time.Now(); l.lastLog.IsZero() || now.Sub(l.lastLog) >= acceptErrorLogInterval {
		l.lastLog = now
		log.Warnf("listener %s cannot accept connections, retrying: %v", l.Addr(), err)
	}
}

func (l *retryListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })
	return l.Listener.Close()
}
