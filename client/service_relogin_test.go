package client

import (
	"context"
	"errors"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/config/source"
	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
)

type attempt string

const (
	unreachable attempt = "unreachable" // the dial fails
	unanswered  attempt = "unanswered"  // the login gets no response
)

// reloginRunID fails the given attempts to log in again with the run id "old" and
// returns the run id the next attempt sends.
func reloginRunID(t *testing.T, attempts ...attempt) string {
	t.Helper()
	var got string
	synctest.Test(t, func(t *testing.T) {
		common := &v1.ClientCommonConfig{}
		common.Transport.WireProtocol = wire.ProtocolV1
		require.NoError(t, common.Complete())

		var svr *Service
		svr, err := NewService(ServiceOptions{
			Common:                 common,
			ConfigSourceAggregator: source.NewAggregator(source.NewConfigSource()),
			ConnectorCreator: func(context.Context, *v1.ClientCommonConfig) Connector {
				if len(attempts) > 0 {
					next := attempts[0]
					attempts = attempts[1:]
					if next == unreachable {
						return &failingConnector{err: errors.New("connection refused")}
					}
				}
				last := len(attempts) == 0
				clientConn, serverConn := net.Pipe()
				go func() {
					defer serverConn.Close()
					var login msg.Login
					if msg.ReadMsgInto(serverConn, &login) != nil {
						return
					}
					if last {
						got = login.RunID
						svr.cancel(nil)
						return
					}
					time.Sleep(time.Hour)
				}()
				return &testConnector{conn: clientConn}
			},
		})
		require.NoError(t, err)
		svr.ctx, svr.cancel = context.WithCancelCause(t.Context())
		svr.runID = "old"
		svr.loopLoginUntilSuccess(20*time.Second, false)
		time.Sleep(2 * time.Hour)
	})
	return got
}

// frps may still hold the session while the network is down, and only the run id
// lets a client take it over at once.
func TestReloginKeepsRunIDWhileServerIsUnreachable(t *testing.T) {
	attempts := make([]attempt, 0, 11)
	for range 10 {
		attempts = append(attempts, unreachable)
	}
	require.Equal(t, "old", reloginRunID(t, append(attempts, "answered")...))
}

func TestReloginDropsRunIDServerDoesNotAnswer(t *testing.T) {
	require.Equal(t, "old", reloginRunID(t, unanswered, unreachable, unanswered, "answered"))
	require.Empty(t, reloginRunID(t, unanswered, unreachable, unanswered, unanswered, "answered"))
}
