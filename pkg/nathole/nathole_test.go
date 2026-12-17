package nathole

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/fatedier/frp/pkg/msg"
)

func listenTestUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// With many ports to open, the sender's message can be there before the receiver
// has started waiting on all of them. The hole it made must still be used.
func TestMakeHoleKeepsEarlyMessage(t *testing.T) {
	key := []byte("key")
	// The hole used to be lost four times out of five.
	for range 8 {
		receiver, sender := listenTestUDP(t), listenTestUDP(t)
		buf, err := EncodeMessage(&msg.NatHoleSid{TransactionID: "t", Sid: "sid"}, key)
		require.NoError(t, err)
		_, err = sender.WriteToUDP(buf, receiver.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)

		conn, raddr, err := MakeHole(context.Background(), receiver, &msg.NatHoleResp{
			Sid:            "sid",
			CandidateAddrs: []string{sender.LocalAddr().String()},
			DetectBehavior: msg.NatHoleDetectBehavior{
				Role:              DetectRoleReceiver,
				ListenRandomPorts: 256,
				ReadTimeoutMs:     1000,
			},
		}, key)
		require.NoError(t, err)
		require.Equal(t, sender.LocalAddr().String(), raddr.String())

		// The hole that is returned has to be open.
		_, err = conn.WriteToUDP([]byte("x"), raddr)
		require.NoError(t, err)
		_ = conn.Close()
	}
}
