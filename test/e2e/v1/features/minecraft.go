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

package features

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/onsi/ginkgo/v2"

	"github.com/fatedier/frp/test/e2e/framework"
	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/mock/server/streamserver"
)

// ─── MC Java handshake helpers ───────────────────────────────────────────────

// mcVarInt appends a Minecraft VarInt (up to 5 bytes, 7 bits per byte,
// high bit = more bytes follow) to buf.
func mcVarInt(buf *bytes.Buffer, v int) {
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			b |= 0x80
		}
		buf.WriteByte(b)
		if v == 0 {
			return
		}
	}
}

// mcString appends a VarInt-prefixed UTF-8 string.
func mcString(buf *bytes.Buffer, s string) {
	mcVarInt(buf, len(s))
	buf.WriteString(s)
}

// buildMCHandshake returns a minimal Minecraft Java Edition Handshake packet
// (packet ID 0x00, next-state = status). The server-address field is set to
// host — that is exactly the value the vhost muxer reads to route the
// connection, so this is what drives the routing under test.
func buildMCHandshake(host string) []byte {
	var payload bytes.Buffer
	mcVarInt(&payload, 0)                                            // packet ID 0x00
	mcVarInt(&payload, 765)                                          // protocol version (1.20.4)
	mcString(&payload, host)                                         // server address → routing key
	_ = binary.Write(&payload, binary.BigEndian, uint16(25565))      // server port
	mcVarInt(&payload, 1)                                            // next state: status

	var pkt bytes.Buffer
	mcVarInt(&pkt, payload.Len())
	pkt.Write(payload.Bytes())
	return pkt.Bytes()
}

// markerBackend returns a custom TCP handler that writes one byte (marker)
// immediately on accept, then drains the connection. The marker lets the test
// tell which of several backends a connection was actually routed to.
func markerBackend(marker byte) func(net.Conn) {
	return func(c net.Conn) {
		defer c.Close()
		_, _ = c.Write([]byte{marker})
		_, _ = io.Copy(io.Discard, c)
	}
}

// ─── Bedrock ping helper (shared with existing pe test) ──────────────────────

// bedrockPing builds an Unconnected Ping packet (0x01) for Bedrock Edition.
func bedrockPing() []byte {
	magic := []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}
	ping := append([]byte{0x01}, make([]byte, 8)...) // id + send time
	ping = append(ping, magic...)
	ping = append(ping, make([]byte, 8)...) // client guid
	return ping
}

var bedrockMagic = []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}

// ─── Tests ───────────────────────────────────────────────────────────────────

var _ = ginkgo.Describe("[Feature: Minecraft proxies]", func() {
	f := framework.NewDefaultFramework()

	// ─────────────────────────── mc (Java Edition) ───────────────────────────

	ginkgo.Describe("mc (Java Edition)", func() {

		// A single mc proxy: connection with the declared hostname reaches the backend.
		ginkgo.It("routes a connection to the backend by server address", func() {
			backendPort := f.AllocPort()
			remotePort := f.AllocPort()

			backend := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(backendPort),
				streamserver.WithCustomHandler(markerBackend(0xAA)))
			f.RunServer("", backend)

			clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "mc"
type = "mc"
customDomains = ["play.example.com"]
localPort = %d
remotePort = %d
`, backendPort, remotePort)
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort), 5*time.Second)
			framework.ExpectNoError(err)
			defer conn.Close()

			_, err = conn.Write(buildMCHandshake("play.example.com"))
			framework.ExpectNoError(err)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			got := make([]byte, 1)
			_, err = io.ReadFull(conn, got)
			framework.ExpectNoError(err)
			framework.ExpectEqual(got[0], byte(0xAA))
		})

		// Two mc proxies sharing one public port, routed by hostname.
		// This is the main value of the mc type: N game servers behind one port.
		ginkgo.It("routes two backends on the same port by server address", func() {
			portA := f.AllocPort()
			portB := f.AllocPort()
			remotePort := f.AllocPort()

			backendA := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(portA),
				streamserver.WithCustomHandler(markerBackend(0xAA)))
			backendB := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(portB),
				streamserver.WithCustomHandler(markerBackend(0xBB)))
			f.RunServer("", backendA)
			f.RunServer("", backendB)

			clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "mc-a"
type = "mc"
customDomains = ["server-a.example.com"]
localPort = %d
remotePort = %d

[[proxies]]
name = "mc-b"
type = "mc"
customDomains = ["server-b.example.com"]
localPort = %d
remotePort = %d
`, portA, remotePort, portB, remotePort)
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			reachMarker := func(host string) byte {
				conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort), 5*time.Second)
				framework.ExpectNoError(dialErr, "dial for host %s", host)
				defer conn.Close()
				_, err := conn.Write(buildMCHandshake(host))
				framework.ExpectNoError(err, "send handshake for %s", host)
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 1)
				_, err = io.ReadFull(conn, buf)
				framework.ExpectNoError(err, "read marker for %s", host)
				return buf[0]
			}

			framework.ExpectEqual(reachMarker("server-a.example.com"), byte(0xAA), "server-a should reach backend A")
			framework.ExpectEqual(reachMarker("server-b.example.com"), byte(0xBB), "server-b should reach backend B")
			// Confirm routing is stable over multiple calls.
			framework.ExpectEqual(reachMarker("server-a.example.com"), byte(0xAA), "server-a stable on second call")
			framework.ExpectEqual(reachMarker("server-b.example.com"), byte(0xBB), "server-b stable on second call")
		})

		// An unregistered hostname should get the connection closed by the muxer.
		ginkgo.It("closes connections with an unregistered server address", func() {
			backendPort := f.AllocPort()
			remotePort := f.AllocPort()

			backend := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(backendPort),
				streamserver.WithCustomHandler(markerBackend(0xAA)))
			f.RunServer("", backend)

			clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "mc"
type = "mc"
customDomains = ["play.example.com"]
localPort = %d
remotePort = %d
`, backendPort, remotePort)
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort), 5*time.Second)
			framework.ExpectNoError(err)
			defer conn.Close()

			_, err = conn.Write(buildMCHandshake("nobody.example.com"))
			framework.ExpectNoError(err)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 1)
			_, readErr := io.ReadFull(conn, buf)
			framework.ExpectTrue(readErr != nil,
				"expected connection closed for unknown hostname, got byte 0x%02x", buf[0])
		})

		// mc proxy works with encryption and compression like other proxy types.
		ginkgo.It("routes with encryption and compression", func() {
			backendPort := f.AllocPort()
			remotePort := f.AllocPort()

			backend := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(backendPort),
				streamserver.WithCustomHandler(markerBackend(0xCC)))
			f.RunServer("", backend)

			clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "mc"
type = "mc"
customDomains = ["play.example.com"]
localPort = %d
remotePort = %d
transport.useEncryption = true
transport.useCompression = true
`, backendPort, remotePort)
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort), 5*time.Second)
			framework.ExpectNoError(err)
			defer conn.Close()

			_, err = conn.Write(buildMCHandshake("play.example.com"))
			framework.ExpectNoError(err)

			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			got := make([]byte, 1)
			_, err = io.ReadFull(conn, got)
			framework.ExpectNoError(err)
			framework.ExpectEqual(got[0], byte(0xCC))
		})

		// Two mc clients each registering the same public port independently —
		// the first client's proxy is replaced when the second one logs in.
		// (Shared-port semantics: last writer wins per domain.)
		ginkgo.It("two frpc instances can share one public port on different domains", func() {
			portA := f.AllocPort()
			portB := f.AllocPort()
			remotePort := f.AllocPort()

			backendA := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(portA),
				streamserver.WithCustomHandler(markerBackend(0xAA)))
			backendB := streamserver.New(streamserver.TCP,
				streamserver.WithBindPort(portB),
				streamserver.WithCustomHandler(markerBackend(0xBB)))
			f.RunServer("", backendA)
			f.RunServer("", backendB)

			confA := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "mc-a"
type = "mc"
customDomains = ["server-a.example.com"]
localPort = %d
remotePort = %d
`, portA, remotePort)
			confB := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "mc-b"
type = "mc"
customDomains = ["server-b.example.com"]
localPort = %d
remotePort = %d
`, portB, remotePort)
			f.RunProcesses(consts.DefaultServerConfig, []string{confA, confB})

			reachMarker := func(host string) byte {
				conn, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remotePort), 5*time.Second)
				framework.ExpectNoError(dialErr)
				defer conn.Close()
				_, err := conn.Write(buildMCHandshake(host))
				framework.ExpectNoError(err)
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 1)
				_, err = io.ReadFull(conn, buf)
				framework.ExpectNoError(err)
				return buf[0]
			}

			framework.ExpectEqual(reachMarker("server-a.example.com"), byte(0xAA))
			framework.ExpectEqual(reachMarker("server-b.example.com"), byte(0xBB))
		})
	})

	// ──────────────────────────── pe (Bedrock Edition) ───────────────────────
	//
	// A full Bedrock login (gophertunnel) is not available in e2e without a
	// real server, so we test what we can at the network level:
	//   • Unconnected Ping → Unconnected Pong (RakNet, before any login)
	//   • The same with encryption + compression on the frp relay
	// Both prove that UDP packets reach frpc, the peRouter handles them, and
	// the response travels back through frps to the client.

	ginkgo.Describe("pe (Bedrock Edition)", func() {

		// Plain relay: same as the base test in combined_proxy.go, isolated here
		// for completeness alongside the variants below.
		for _, variant := range transportVariants {
			ginkgo.It("answers a Bedrock server list ping, "+variant.name, func() {
				remotePort := f.AllocPort()
				clientConf := consts.DefaultClientConfig + "\n" + variant.extra + fmt.Sprintf(`
[[proxies]]
name = "pe"
type = "pe"
remotePort = %d
[proxies.forcedHosts]
"play.example.com" = "127.0.0.1:%d"
`, remotePort, f.AllocPort())
				f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

				conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", remotePort))
				framework.ExpectNoError(err)
				defer conn.Close()
				_, err = conn.Write(bedrockPing())
				framework.ExpectNoError(err)
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				pong := make([]byte, 1500)
				n, err := conn.Read(pong)
				framework.ExpectNoError(err)
				framework.ExpectEqual(pong[0], byte(0x1c), "first byte must be Unconnected Pong (0x1c)")
				framework.ExpectTrue(bytes.Contains(pong[:n], bedrockMagic), "pong must contain RakNet magic")
			})
		}

		// Encryption + compression on the frp relay: exercises the relay code
		// path that the relay-encryption fix (v1.10.86) addressed for UDP-based
		// proxy types.
		ginkgo.It("answers a Bedrock server list ping with encryption and compression", func() {
			remotePort := f.AllocPort()
			clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "pe"
type = "pe"
remotePort = %d
transport.useEncryption = true
transport.useCompression = true
[proxies.forcedHosts]
"play.example.com" = "127.0.0.1:%d"
`, remotePort, f.AllocPort())
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", remotePort))
			framework.ExpectNoError(err)
			defer conn.Close()
			_, err = conn.Write(bedrockPing())
			framework.ExpectNoError(err)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			pong := make([]byte, 1500)
			n, err := conn.Read(pong)
			framework.ExpectNoError(err)
			framework.ExpectEqual(pong[0], byte(0x1c), "first byte must be Unconnected Pong (0x1c)")
			framework.ExpectTrue(bytes.Contains(pong[:n], bedrockMagic), "pong must contain RakNet magic")
		})

		// Two pe proxies on different ports, each with their own forcedHosts —
		// both should respond independently.
		ginkgo.It("two pe proxies on different ports each answer pings", func() {
			portX := f.AllocPort()
			portY := f.AllocPort()
			clientConf := consts.DefaultClientConfig + fmt.Sprintf(`
[[proxies]]
name = "pe-x"
type = "pe"
remotePort = %d
[proxies.forcedHosts]
"server-x.example.com" = "127.0.0.1:%d"

[[proxies]]
name = "pe-y"
type = "pe"
remotePort = %d
[proxies.forcedHosts]
"server-y.example.com" = "127.0.0.1:%d"
`, portX, f.AllocPort(), portY, f.AllocPort())
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			pingAndCheck := func(port int, label string) {
				conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", port))
				framework.ExpectNoError(err, label)
				defer conn.Close()
				_, err = conn.Write(bedrockPing())
				framework.ExpectNoError(err, label)
				_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				pong := make([]byte, 1500)
				n, err := conn.Read(pong)
				framework.ExpectNoError(err, label)
				framework.ExpectEqual(pong[0], byte(0x1c), label+": first byte must be 0x1c")
				framework.ExpectTrue(bytes.Contains(pong[:n], bedrockMagic), label+": pong must contain magic")
			}

			pingAndCheck(portX, "pe-x")
			pingAndCheck(portY, "pe-y")
		})
	})
})
