package features

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"time"

	"github.com/onsi/ginkgo/v2"

	"github.com/fatedier/frp/test/e2e/framework"
	"github.com/fatedier/frp/test/e2e/framework/consts"
	"github.com/fatedier/frp/test/e2e/pkg/request"
)

// transportVariants are the options that change what the relayed bytes look
// like on the way.
var transportVariants = []struct{ name, extra string }{
	{"v2", ""},
	{"v1", `transport.wireProtocol = "v1"`},
}

const encryptedAndCompressed = `
		transport.useEncryption = true
		transport.useCompression = true
`

var _ = ginkgo.Describe("[Feature: Combined proxies]", func() {
	f := framework.NewDefaultFramework()

	expectBoth := func(port int, explain string) {
		for _, protocol := range []string{"tcp", "udp"} {
			framework.NewRequestExpect(f).
				RequestModify(func(r *request.Request) { r.Timeout(5 * time.Second) }).
				Protocol(protocol).Port(port).Explain(explain + " " + protocol).Ensure()
		}
	}

	for _, variant := range transportVariants {
		ginkgo.It("tcp+udp serves both on one port, "+variant.name, func() {
			plain, wrapped := f.AllocPort(), f.AllocPort()
			proxyConf := func(name string, remotePort int, extra string) string {
				return fmt.Sprintf(`
		[[proxies]]
		name = "%s"
		type = "tcp+udp"
		localPort = {{ .%s }}
		localPortUDP = {{ .%s }}
		remotePort = %d
		`, name, framework.TCPEchoServerPort, framework.UDPEchoServerPort, remotePort) + extra
			}
			clientConf := consts.DefaultClientConfig + "\n" + variant.extra +
				proxyConf("plain", plain, "") + proxyConf("wrapped", wrapped, encryptedAndCompressed)
			f.RunProcesses(consts.DefaultServerConfig, []string{clientConf})

			expectBoth(plain, "plain")
			expectBoth(wrapped, "encrypted and compressed")
		})

		// A server list ping answered by the router on frpc: it shows packets
		// making it there and back, without needing a whole Bedrock login.
		ginkgo.It("pe answers a Bedrock server list ping, "+variant.name, func() {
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

			magic := []byte{0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe, 0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78}
			ping := append([]byte{0x01}, make([]byte, 8)...) // id, send time
			ping = append(ping, magic...)
			ping = append(ping, make([]byte, 8)...) // client guid

			// By hand: the request helper puts a length in front of the body.
			conn, err := net.Dial("udp", fmt.Sprintf("127.0.0.1:%d", remotePort))
			framework.ExpectNoError(err)
			defer conn.Close()
			_, err = conn.Write(ping)
			framework.ExpectNoError(err)
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			pong := make([]byte, 1500)
			n, err := conn.Read(pong)
			framework.ExpectNoError(err)
			framework.ExpectEqual(pong[0], byte(0x1c))
			framework.ExpectTrue(bytes.Contains(pong[:n], magic))
		})

		// xtcp+xudp opens no hole here - there is no STUN server to ask - so it
		// covers the relay it falls back to.
		for _, proxyType := range []string{"stcp+sudp", "xtcp+xudp"} {
			ginkgo.It(proxyType+" serves both to a visitor, "+variant.name, func() {
				// frps ends each side's encryption on its own, so the two need not
				// agree on using it.
				plain, wrapped, mixed := f.AllocPort(), f.AllocPort(), f.AllocPort()
				stun := fmt.Sprintf("natHoleStunServer = \"127.0.0.1:%d\"\n", f.AllocPort())
				base := consts.DefaultClientConfig + "\n" + stun + variant.extra
				proxyConf := func(name string, extra string) string {
					return fmt.Sprintf(`
		[[proxies]]
		name = "%s"
		type = "%s"
		secretKey = "abc"
		localPort = {{ .%s }}
		localPortUDP = {{ .%s }}
		`, name, proxyType, framework.TCPEchoServerPort, framework.UDPEchoServerPort) + extra
				}
				visitorConf := func(name string, bindPort int, extra string) string {
					conf := fmt.Sprintf(`
		[[visitors]]
		name = "%s-visitor"
		type = "%s"
		serverName = "%s"
		secretKey = "abc"
		bindPort = %d
		`, name, proxyType, name, bindPort)
					if proxyType == "xtcp+xudp" {
						conf += "fallbackTimeoutMs = 200\n"
					}
					return conf + extra
				}
				f.RunProcesses(consts.DefaultServerConfig, []string{
					base + proxyConf("plain", "") + proxyConf("wrapped", encryptedAndCompressed) +
						proxyConf("mixed", encryptedAndCompressed),
					base + visitorConf("plain", plain, "") + visitorConf("wrapped", wrapped, encryptedAndCompressed) +
						visitorConf("mixed", mixed, ""),
				})

				expectBoth(plain, "plain")
				expectBoth(wrapped, "encrypted and compressed")
				expectBoth(mixed, "encrypted on the proxy side only")
			})
		}
	}

	// metricsServer opens a port of its own; the firewall's web switch covers it
	// like the dashboard's.
	ginkgo.It("the firewall covers the metrics port", func() {
		metricsPort := f.AllocPort()
		writeFirewallState(f, map[string]any{
			"enabled": true, "webPort": true, "default": "allow",
			"rules": []map[string]any{
				{"id": "e2e", "action": "deny", "cidr": "127.0.0.1", "port": fmt.Sprint(metricsPort)},
			},
			"provider": map[string]any{"mode": "off"},
		})
		f.RunProcesses(consts.DefaultServerConfig+fmt.Sprintf(`
		metricsServer.port = %d
		`, metricsPort), nil)

		framework.NewRequestExpect(f).RequestModify(func(r *request.Request) {
			r.HTTP().Port(metricsPort).HTTPParams(http.MethodGet, "", "/healthz", nil)
		}).ExpectError(true).Ensure()
	})
})
