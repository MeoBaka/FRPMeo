// Throughput benchmark for FRPCustom proxy types.
//
// Usage:
//
//	go run ./test/benchmark -frps ./bin/frps -frpc ./bin/frpc
//	go run ./test/benchmark -frps ./bin/frps -frpc ./bin/frpc -size 128 -types tcp,stcp,xtcp,vnet
//
// Flags:
//
//	-frps   path to frps binary (default: ./bin/frps)
//	-frpc   path to frpc binary (default: ./bin/frpc)
//	-size   MB to send per test (default: 64)
//	-types  comma-separated list of types to test (default: all)
//	-v      verbose: print frps/frpc output on failure
//
// VirtualNet (vnet) case requires CAP_NET_ADMIN or root to create TUN devices.
// It is skipped automatically on machines without that capability.
// Run with sudo or in a privileged container to include it.

package main

import (
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ── port allocator ────────────────────────────────────────────────────────────

var (
	portMu   sync.Mutex
	nextPort = 20100
)

func allocPort() int {
	portMu.Lock()
	defer portMu.Unlock()
	for {
		p := nextPort
		nextPort++
		ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			ln.Close()
			return p
		}
	}
}

// ── sink server ───────────────────────────────────────────────────────────────

// sinkServer accepts one TCP connection, discards all bytes, then reports how
// many it received and how long the transfer took. It is meant to measure
// receive throughput from the proxy's perspective.
type sinkResult struct {
	bytes    int64
	duration time.Duration
	err      error
}

func startSink(port int) chan sinkResult { return startSinkOn("127.0.0.1", port) }

func startSinkOn(host string, port int) chan sinkResult {
	ch := make(chan sinkResult, 1)
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		ch <- sinkResult{err: err}
		return ch
	}
	go func() {
		defer ln.Close()
		// Loop: accept connections until one completes the handshake.
		// Early connections may be reset by frps before frpc's work-connection
		// pool is ready; keeping the listener alive lets retries work.
		for {
			conn, err := ln.Accept()
			if err != nil {
				ch <- sinkResult{err: err}
				return
			}
			// Handshake: read 1-byte probe, write 1-byte ack.
			// If anything fails (reset, timeout) this was a spurious connection;
			// close it and wait for the next one.
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			probe := make([]byte, 1)
			if _, err := io.ReadFull(conn, probe); err != nil {
				conn.Close()
				continue
			}
			if _, err := conn.Write([]byte{0x01}); err != nil {
				conn.Close()
				continue
			}
			conn.SetDeadline(time.Time{})
			// Handshake done — this is the benchmark connection.
			start := time.Now()
			n, err := io.Copy(io.Discard, conn)
			conn.Close()
			ch <- sinkResult{bytes: n, duration: time.Since(start), err: err}
			return
		}
	}()
	return ch
}

// ── process helpers ───────────────────────────────────────────────────────────

type proc struct {
	cmd    *exec.Cmd
	stdout strings.Builder
	stderr strings.Builder
}

func startProc(binary, cfgPath string) (*proc, error) {
	p := &proc{}
	p.cmd = exec.Command(binary, "-c", cfgPath)
	p.cmd.Stdout = &p.stdout
	p.cmd.Stderr = &p.stderr
	return p, p.cmd.Start()
}

func (p *proc) stop() {
	if p.cmd.Process != nil {
		_ = p.cmd.Process.Kill()
		_ = p.cmd.Wait()
	}
}

func writeConfig(dir, name, content string) (string, error) {
	path := filepath.Join(dir, name+".toml")
	return path, os.WriteFile(path, []byte(content), 0o600)
}

func waitTCP(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}

// ── TUN availability check ────────────────────────────────────────────────────

// checkTUN returns true if this process can create a TUN device.
// Creating a TUN requires CAP_NET_ADMIN or root; on most VMs this will return
// false unless the process is privileged.
func checkTUN() bool {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	defer f.Close()

	// TUNSETIFF ioctl (Linux, little-endian): try to allocate a TUN interface.
	// Name field is left empty → kernel picks a name.
	const TUNSETIFF = 0x400454ca
	const IFF_TUN = 0x0001
	const IFF_NO_PI = 0x1000
	type ifreq struct {
		name  [16]byte
		flags uint16
		_     [22]byte
	}
	req := ifreq{flags: IFF_TUN | IFF_NO_PI}
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), TUNSETIFF, uintptr(unsafe.Pointer(&req)))
	return errno == 0
}

// ── benchmark cases ───────────────────────────────────────────────────────────

type benchCase struct {
	label         string
	transport     string // tcp | kcp | quic | websocket
	proxyType     string // tcp | stcp | xtcp | vnet
	needVisitor   bool   // stcp / xtcp / vnet need a second frpc
	needVirtualNet bool  // VirtualNet: needs CAP_NET_ADMIN to create TUN devices
}

var allCases = []benchCase{
	{label: "tcp  (transport=tcp)   ", transport: "tcp", proxyType: "tcp"},
	{label: "tcp  (transport=kcp)   ", transport: "kcp", proxyType: "tcp"},
	{label: "tcp  (transport=quic)  ", transport: "quic", proxyType: "tcp"},
	{label: "tcp  (transport=ws)    ", transport: "websocket", proxyType: "tcp"},
	{label: "stcp (relay, quic)     ", transport: "quic", proxyType: "stcp", needVisitor: true},
	{label: "xtcp (relay, quic)     ", transport: "quic", proxyType: "xtcp", needVisitor: true},
	{label: "vnet (xtcp+virtual_net)", transport: "quic", proxyType: "vnet", needVisitor: true, needVirtualNet: true},
}

// ── single run ────────────────────────────────────────────────────────────────

type result struct {
	label    string
	mbps     float64
	duration time.Duration
	err      error
}

// vnet virtual IPs used for the VirtualNet loopback test.
// Provider and visitor get distinct /32 host addresses on separate "subnets"
// (100.30.1.x and 100.30.2.x) to avoid routing table conflicts when both
// TUN interfaces live on the same machine.
const (
	vnetProviderIP = "100.30.1.1/32"
	vnetVisitorIP  = "100.30.2.1/32"
	vnetDestIP     = "100.30.1.1" // visitor routes traffic here → through tunnel
)

// extServer holds an already-running frps address to use instead of starting one.
type extServer struct {
	host       string
	port       int
	kcpPort    int
	quicPort   int
	token      string
	tls        bool
	remotePort int // port on external server for tcp proxy (0 = skip that case)
}

func runCase(frps, frpc, tmpDir string, sizeMB int, bc benchCase, ext *extServer) result {
	res := result{label: bc.label}

	// External server: only TCP transport is available (no separate kcp/quic ports).
	if ext != nil {
		bc.transport = "tcp"
	}

	// VirtualNet requires a TUN device; skip gracefully if unavailable.
	if bc.needVirtualNet && !checkTUN() {
		res.err = fmt.Errorf("SKIP — needs CAP_NET_ADMIN (run as root or in a privileged container)")
		return res
	}

	bindPort := allocPort()
	kcpPort := allocPort()
	quicPort := allocPort()
	sinkPort := allocPort()
	remotePort := allocPort()
	visitorPort := allocPort()

	// When using an external server, override address/ports used in frpc configs.
	serverAddr := "127.0.0.1"
	svrBindPort, svrKCPPort, svrQUICPort := bindPort, kcpPort, quicPort
	extToken, extTLS := "", false
	if ext != nil {
		serverAddr = ext.host
		svrBindPort, svrKCPPort, svrQUICPort = ext.port, ext.kcpPort, ext.quicPort
		extToken, extTLS = ext.token, ext.tls
		// TCP proxy needs an open port on the external server.
		if bc.proxyType == "tcp" {
			if ext.remotePort == 0 {
				res.err = fmt.Errorf("SKIP — tcp proxy needs -rport <port> in external mode")
				return res
			}
			remotePort = ext.remotePort
		}
	}

	// ── sink (local backend) ──────────────────────────────────────────────────
	// VirtualNet: sink must listen on all interfaces so the provider's TUN
	// (vnetDestIP) can receive connections routed through the tunnel.
	var sinkCh chan sinkResult
	if bc.needVirtualNet {
		sinkCh = startSinkOn("0.0.0.0", sinkPort)
	} else {
		sinkCh = startSink(sinkPort)
	}

	// ── frps config (skipped when using external server) ─────────────────────
	var serverCfgPath string
	if ext == nil {
		serverCfg := fmt.Sprintf(`
bindPort    = %d
kcpBindPort = %d
quicBindPort= %d
log.level   = "warn"
`, bindPort, kcpPort, quicPort)
		var cfgErr error
		serverCfgPath, cfgErr = writeConfig(tmpDir, fmt.Sprintf("frps-%d", bindPort), serverCfg)
		if cfgErr != nil {
			res.err = cfgErr
			return res
		}
	}

	// ── frpc provider config ──────────────────────────────────────────────────
	var providerProxy string
	switch bc.proxyType {
	case "tcp":
		providerProxy = fmt.Sprintf(`
[[proxies]]
name       = "bench"
type       = "tcp"
localPort  = %d
remotePort = %d
`, sinkPort, remotePort)
	case "stcp":
		providerProxy = fmt.Sprintf(`
[[proxies]]
name      = "bench"
type      = "stcp"
secretKey = "benchkey"
localPort = %d
`, sinkPort)
	case "xtcp":
		providerProxy = fmt.Sprintf(`
[[proxies]]
name      = "bench"
type      = "xtcp"
secretKey = "benchkey"
localPort = %d
`, sinkPort)
	case "vnet":
		// VirtualNet: xtcp proxy + virtual_net plugin. The TUN device at
		// vnetProviderIP handles incoming IP packets; no localPort needed.
		providerProxy = `
[[proxies]]
name      = "bench"
type      = "xtcp"
secretKey = "benchkey"

[proxies.plugin]
type = "virtual_net"
`
	}

	// For KCP and QUIC, frpc must connect to the matching protocol port on frps.
	serverPort := svrBindPort
	switch bc.transport {
	case "kcp":
		serverPort = svrKCPPort
	case "quic":
		serverPort = svrQUICPort
	}

	var providerVNetHeader string
	if bc.needVirtualNet {
		providerVNetHeader = fmt.Sprintf(`
[virtualNet]
address = %q

[featureGates]
VirtualNet = true
`, vnetProviderIP)
	}

	authLine := ""
	if extToken != "" {
		authLine = fmt.Sprintf("auth.token = %q\n", extToken)
	}
	tlsLine := ""
	if extTLS {
		tlsLine = "tls.enable = true\n"
	}
	providerCfg := fmt.Sprintf("serverAddr = %q\nserverPort = %d\nlog.level  = \"warn\"\n%s[transport]\nprotocol = %q\n%s",
		serverAddr, serverPort, authLine, bc.transport, tlsLine) + providerVNetHeader + providerProxy

	providerPath, err := writeConfig(tmpDir, fmt.Sprintf("frpc-provider-%d", bindPort), providerCfg)
	if err != nil {
		res.err = err
		return res
	}

	// ── start frps (skipped when using external server) ───────────────────────
	if ext == nil {
		frpsProc, err := startProc(frps, serverCfgPath)
		if err != nil {
			res.err = fmt.Errorf("start frps: %w", err)
			return res
		}
		defer frpsProc.stop()

		if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", bindPort), 5*time.Second); err != nil {
			res.err = fmt.Errorf("frps not ready: %w", err)
			return res
		}
	}

	// ── start frpc provider ───────────────────────────────────────────────────
	providerProc, err := startProc(frpc, providerPath)
	if err != nil {
		res.err = fmt.Errorf("start frpc provider: %w", err)
		return res
	}
	defer providerProc.stop()

	// Give frpc provider time to connect to frps and register its proxy.
	time.Sleep(1 * time.Second)

	// ── optional frpc visitor (stcp / xtcp / vnet) ───────────────────────────
	var connectPort int
	if bc.needVisitor {
		if bc.needVirtualNet {
			// VirtualNet: no local TCP port on visitor; we connect directly to
			// the provider's TUN IP. connectPort = sinkPort is used below.
			connectPort = sinkPort
		} else {
			connectPort = visitorPort
		}
		var visitorConf string
		switch bc.proxyType {
		case "stcp":
			visitorConf = fmt.Sprintf(`
[[visitors]]
name       = "bench-visitor"
type       = "stcp"
serverName = "bench"
secretKey  = "benchkey"
bindPort   = %d
`, visitorPort)
		case "xtcp":
			visitorConf = fmt.Sprintf(`
[[visitors]]
name             = "bench-visitor"
type             = "xtcp"
serverName       = "bench"
secretKey        = "benchkey"
bindPort         = %d
fallbackTimeoutMs = 500
`, visitorPort)
		case "vnet":
			// VirtualNet visitor: xtcp visitor + virtual_net plugin.
			// bindPort = -1: no local TCP port; routing is IP-level via TUN.
			visitorConf = fmt.Sprintf(`
[[visitors]]
name              = "bench-visitor"
type              = "xtcp"
serverName        = "bench"
secretKey         = "benchkey"
bindPort          = -1
fallbackTimeoutMs = 500

[visitors.plugin]
type          = "virtual_net"
destinationIP = %q
`, vnetDestIP)
		}

		var visitorVNetHeader string
		if bc.needVirtualNet {
			visitorVNetHeader = fmt.Sprintf(`
[virtualNet]
address = %q

[featureGates]
VirtualNet = true
`, vnetVisitorIP)
		}

		visitorCfg := fmt.Sprintf("serverAddr = %q\nserverPort = %d\nlog.level  = \"warn\"\n%s[transport]\nprotocol = %q\n%s",
			serverAddr, serverPort, authLine, bc.transport, tlsLine) + visitorVNetHeader + visitorConf

		visitorPath, err := writeConfig(tmpDir, fmt.Sprintf("frpc-visitor-%d", bindPort), visitorCfg)
		if err != nil {
			res.err = err
			return res
		}
		visitorProc, err := startProc(frpc, visitorPath)
		if err != nil {
			res.err = fmt.Errorf("start frpc visitor: %w", err)
			return res
		}
		defer visitorProc.stop()

		if bc.needVirtualNet {
			// VirtualNet: wait for the TUN device to come up and the xtcp
			// tunnel to be established. The sink listens on vnetDestIP
			// (provider's TUN), so we probe that directly.
			vnetAddr := fmt.Sprintf("%s:%d", vnetDestIP, sinkPort)
			if err := waitTCP(vnetAddr, 20*time.Second); err != nil {
				res.err = fmt.Errorf("vnet TUN not ready: %w", err)
				return res
			}
		} else {
			// Wait for visitor port to be ready.
			if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", visitorPort), 15*time.Second); err != nil {
				res.err = fmt.Errorf("visitor port not ready: %w", err)
				return res
			}
		}
	} else {
		connectPort = remotePort
		// Wait for remote port (frps opens it once frpc registers the proxy).
		if err := waitTCP(fmt.Sprintf("%s:%d", serverAddr, remotePort), 10*time.Second); err != nil {
			res.err = fmt.Errorf("remote port not ready: %w", err)
			return res
		}
		// Brief pause for frpc work-connection pool to fill.
		time.Sleep(500 * time.Millisecond)
	}

	// ── send data ─────────────────────────────────────────────────────────────
	// Connect with retry: frps opens the port when frpc registers the proxy,
	// but frpc's work-connection pool may not be filled yet. We detect this
	// with a round-trip handshake: send 0x00, expect 0x01 back from the sink.
	// A connection reset or read timeout means the pool is not ready yet.
	//
	// VirtualNet: connect directly to the provider's TUN IP. Traffic for
	// vnetDestIP is intercepted by the visitor's TUN and routed through the
	// xtcp tunnel (on a single machine the kernel may also use a direct route,
	// but TUN read overhead on the provider side is still measured).
	// TCP proxy: data port is on the server; visitor/vnet always bind locally.
	connectHost := serverAddr
	if bc.needVisitor {
		connectHost = "127.0.0.1"
	}
	if bc.needVirtualNet {
		connectHost = vnetDestIP
	}
	var conn net.Conn
	for attempt := 0; attempt < 20; attempt++ {
		c, dialErr := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", connectHost, connectPort), 5*time.Second)
		if dialErr != nil {
			res.err = fmt.Errorf("dial: %w", dialErr)
			return res
		}
		c.SetDeadline(time.Now().Add(3 * time.Second))
		_, wErr := c.Write([]byte{0x00})
		if wErr != nil {
			c.Close()
			time.Sleep(200 * time.Millisecond)
			continue
		}
		ack := make([]byte, 1)
		_, rErr := io.ReadFull(c, ack)
		c.SetDeadline(time.Time{})
		if rErr == nil && ack[0] == 0x01 {
			conn = c
			break
		}
		c.Close()
		time.Sleep(200 * time.Millisecond)
	}
	if conn == nil {
		res.err = fmt.Errorf("proxy not ready after retries (work-conn pool never filled)")
		return res
	}
	defer conn.Close()
	total := int64(sizeMB) * 1024 * 1024
	buf := make([]byte, 64*1024)
	rand.Read(buf) // random data to prevent compression artifacts

	var sent int64
	for sent < total {
		n := int64(len(buf))
		if sent+n > total {
			n = total - sent
		}
		written, err := conn.Write(buf[:n])
		if err != nil {
			res.err = fmt.Errorf("write: %w", err)
			conn.Close()
			return res
		}
		sent += int64(written)
	}
	conn.Close()

	// ── wait for sink ─────────────────────────────────────────────────────────
	select {
	case sr := <-sinkCh:
		if sr.err != nil && sr.err != io.EOF {
			res.err = sr.err
			return res
		}
		res.duration = sr.duration
		res.mbps = float64(sr.bytes) / sr.duration.Seconds() / (1024 * 1024)
	case <-time.After(30 * time.Second):
		res.err = fmt.Errorf("sink timeout")
	}
	return res
}

// ── main ──────────────────────────────────────────────────────────────────────

func main() {
	frpsPath  := flag.String("frps", "./bin/frps", "path to frps binary")
	frpcPath  := flag.String("frpc", "./bin/frpc", "path to frpc binary")
	sizeMB    := flag.Int("size", 64, "MB to send per test")
	typesStr  := flag.String("types", "", "comma-separated subset to run (e.g. tcp,stcp,xtcp)")
	verbose   := flag.Bool("v", false, "print frps/frpc output on failure")
	extHost   := flag.String("server", "", "external frps host (skips starting local frps)")
	extPort   := flag.Int("server-port", 7000, "external frps TCP bind port")
	extKCP    := flag.Int("kcp-port", 0, "external frps KCP port (0 = same as server-port)")
	extQUIC   := flag.Int("quic-port", 0, "external frps QUIC port (0 = same as server-port)")
	extToken  := flag.String("token", "", "auth token for external frps")
	extTLSFlg := flag.Bool("tls", false, "connect to external frps with TLS")
	extRPort  := flag.Int("rport", 0, "port on external server for tcp proxy (0 = skip tcp proxy cases)")
	flag.Parse()

	// Build extServer from flags if -server is given.
	var ext *extServer
	if *extHost != "" {
		kcp, quic := *extKCP, *extQUIC
		if kcp == 0 {
			kcp = *extPort
		}
		if quic == 0 {
			quic = *extPort
		}
		ext = &extServer{
			host:       *extHost,
			port:       *extPort,
			kcpPort:    kcp,
			quicPort:   quic,
			token:      *extToken,
			tls:        *extTLSFlg,
			remotePort: *extRPort,
		}
	}

	// Validate binaries (frps only needed when running locally).
	binsToCheck := []string{*frpcPath}
	if ext == nil {
		binsToCheck = append(binsToCheck, *frpsPath)
	}
	for _, p := range binsToCheck {
		if _, err := os.Stat(p); err != nil {
			fmt.Fprintf(os.Stderr, "binary not found: %s\n", p)
			os.Exit(1)
		}
	}

	// Filter cases.
	want := map[string]bool{}
	if *typesStr != "" {
		for _, t := range strings.Split(*typesStr, ",") {
			want[strings.TrimSpace(t)] = true
		}
	}
	var cases []benchCase
	for _, bc := range allCases {
		if len(want) == 0 || slices.ContainsFunc([]string{bc.proxyType, bc.transport}, func(s string) bool { return want[s] }) {
			cases = append(cases, bc)
		}
	}

	tmpDir, err := os.MkdirTemp("", "frp-bench-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmpDir)

	fmt.Printf("\n=== FRPCustom Throughput Benchmark (%d MB per test) ===\n\n", *sizeMB)
	fmt.Printf("%-38s  %10s  %12s\n", "Type", "MB/s", "Duration")
	fmt.Printf("%s\n", strings.Repeat("-", 65))

	var results []result
	for _, bc := range cases {
		fmt.Printf("%-38s  ... running\r", bc.label)
		r := runCase(*frpsPath, *frpcPath, tmpDir, *sizeMB, bc, ext)
		results = append(results, r)

		if r.err != nil {
			errMsg := r.err.Error()
			prefix := "ERROR"
			if strings.HasPrefix(errMsg, "SKIP") {
				prefix = "SKIP "
			}
			fmt.Printf("%-38s  %10s  %12s  %s: %v\n", bc.label, "-", "-", prefix, r.err)
			if *verbose && prefix == "ERROR" {
				fmt.Println("  (check frps/frpc output in", tmpDir, ")")
			}
		} else {
			fmt.Printf("%-38s  %10.1f  %12s\n",
				bc.label,
				r.mbps,
				r.duration.Round(time.Millisecond).String())
		}
	}

	fmt.Printf("\n%s\n", strings.Repeat("=", 65))

	// Rank by throughput.
	var ok []result
	for _, r := range results {
		if r.err == nil {
			ok = append(ok, r)
		}
	}
	if len(ok) > 1 {
		best := ok[0]
		for _, r := range ok[1:] {
			if r.mbps > best.mbps {
				best = r
			}
		}
		fmt.Printf("\nFastest: %s (%.1f MB/s)\n", strings.TrimSpace(best.label), best.mbps)
		fmt.Printf("\nRelative to fastest:\n")
		for _, r := range ok {
			pct := r.mbps / best.mbps * 100
			bar := strings.Repeat("█", int(pct/5))
			fmt.Printf("  %-38s  %5.1f%%  %s\n", r.label, pct, bar)
		}
	}
	fmt.Println()
}
