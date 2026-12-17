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

package visitor

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	v1 "github.com/fatedier/frp/pkg/config/v1"
	"github.com/fatedier/frp/pkg/msg"
	"github.com/fatedier/frp/pkg/proto/wire"
)

// The manager outlives a control connection, and frps may come back as another
// version: a visitor that kept the packet codec of the first login would talk
// binary to one that only knows json.
func TestUpdateSessionReplacesUDPPacketCodec(t *testing.T) {
	vm := NewManager(context.Background(), &v1.ClientCommonConfig{}, nil)
	defer vm.Close()

	_, err := vm.helper.ConnectServer()
	require.Error(t, err, "there is no session yet")

	connect := func() (*msg.Conn, error) { return nil, nil }
	vm.UpdateSession("first", connect, nil, wire.UDPPacketCodecBinary)
	require.Equal(t, "first", vm.helper.RunID())
	require.Equal(t, wire.UDPPacketCodecBinary, udpPacketCodecFromHelper(vm.helper))

	vm.UpdateSession("second", connect, nil, "")
	require.Equal(t, "second", vm.helper.RunID())
	require.Empty(t, udpPacketCodecFromHelper(vm.helper))
}
