// Throughput benchmark for FRPCustom proxy types.
//
// Usage:
//
//	go run ./test/benchmark -frps ./bin/frps -frpc ./bin/frpc
//	go run ./test/benchmark -frps ./bin/frps -frpc ./bin/frpc -size 128 -types tcp,stcp,xtcp
//
// Flags:
//
//	-frps   path to frps binary (default: ./bin/frps)
//	-frpc   path to frpc binary (default: ./bin/frpc)
//	-size   MB to send per test (default: 64)
//	-types  comma-separated list of types to test (default: all)
//	-v      verbose: print frps/frpc output on failure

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
	"time"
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

func startSink(port int) chan sinkResult {
	ch := make(chan sinkResult, 1)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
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

// ── benchmark cases ───────────────────────────────────────────────────────────

type benchCase struct {
	label      string
	transport  string // tcp | kcp | quic | websocket
	proxyType  string // tcp | stcp | xtcp
	needVisitor bool   // stcp / xtcp need a second frpc
}

var allCases = []benchCase{
	{label: "tcp  (transport=tcp)   ", transport: "tcp", proxyType: "tcp"},
	{label: "tcp  (transport=kcp)   ", transport: "kcp", proxyType: "tcp"},
	{label: "tcp  (transport=quic)  ", transport: "quic", proxyType: "tcp"},
	{label: "tcp  (transport=ws)    ", transport: "websocket", proxyType: "tcp"},
	{label: "stcp (relay, quic)     ", transport: "quic", proxyType: "stcp", needVisitor: true},
	{label: "xtcp (relay, quic)     ", transport: "quic", proxyType: "xtcp", needVisitor: true},
}

// ── single run ────────────────────────────────────────────────────────────────

type result struct {
	label    string
	mbps     float64
	duration time.Duration
	err      error
}

func runCase(frps, frpc, tmpDir string, sizeMB int, bc benchCase) result {
	res := result{label: bc.label}

	bindPort := allocPort()
	kcpPort := allocPort()
	quicPort := allocPort()
	sinkPort := allocPort()
	remotePort := allocPort()
	visitorPort := allocPort()

	// ── sink (local backend) ──────────────────────────────────────────────────
	sinkCh := startSink(sinkPort)

	// ── frps config ───────────────────────────────────────────────────────────
	serverCfg := fmt.Sprintf(`
bindPort    = %d
kcpBindPort = %d
quicBindPort= %d
log.level   = "warn"
`, bindPort, kcpPort, quicPort)
	serverCfgPath, err := writeConfig(tmpDir, fmt.Sprintf("frps-%d", bindPort), serverCfg)
	if err != nil {
		res.err = err
		return res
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
	}

	// For KCP and QUIC, frpc must connect to the matching protocol port on frps.
	serverPort := bindPort
	switch bc.transport {
	case "kcp":
		serverPort = kcpPort
	case "quic":
		serverPort = quicPort
	}

	providerCfg := fmt.Sprintf(`
serverAddr = "127.0.0.1"
serverPort = %d
log.level  = "warn"
[transport]
protocol = %q
`, serverPort, bc.transport) + providerProxy

	providerPath, err := writeConfig(tmpDir, fmt.Sprintf("frpc-provider-%d", bindPort), providerCfg)
	if err != nil {
		res.err = err
		return res
	}

	// ── start frps ────────────────────────────────────────────────────────────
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

	// ── start frpc provider ───────────────────────────────────────────────────
	providerProc, err := startProc(frpc, providerPath)
	if err != nil {
		res.err = fmt.Errorf("start frpc provider: %w", err)
		return res
	}
	defer providerProc.stop()

	// Give frpc provider time to connect to frps and register its proxy.
	time.Sleep(1 * time.Second)

	// ── optional frpc visitor (stcp / xtcp) ───────────────────────────────────
	var connectPort int
	if bc.needVisitor {
		connectPort = visitorPort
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
		}
		visitorCfg := fmt.Sprintf(`
serverAddr = "127.0.0.1"
serverPort = %d
log.level  = "warn"
[transport]
protocol = %q
`, serverPort, bc.transport) + visitorConf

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

		// Wait for visitor port to be ready.
		if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", visitorPort), 15*time.Second); err != nil {
			res.err = fmt.Errorf("visitor port not ready: %w", err)
			return res
		}
	} else {
		connectPort = remotePort
		// Wait for remote port (frps opens it once frpc registers the proxy).
		if err := waitTCP(fmt.Sprintf("127.0.0.1:%d", remotePort), 10*time.Second); err != nil {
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
	var conn net.Conn
	for attempt := 0; attempt < 20; attempt++ {
		c, dialErr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", connectPort), 5*time.Second)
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
	frpsPath := flag.String("frps", "./bin/frps", "path to frps binary")
	frpcPath := flag.String("frpc", "./bin/frpc", "path to frpc binary")
	sizeMB   := flag.Int("size", 64, "MB to send per test")
	typesStr := flag.String("types", "", "comma-separated subset to run (e.g. tcp,stcp,xtcp)")
	verbose  := flag.Bool("v", false, "print frps/frpc output on failure")
	flag.Parse()

	// Validate binaries.
	for _, p := range []string{*frpsPath, *frpcPath} {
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
		r := runCase(*frpsPath, *frpcPath, tmpDir, *sizeMB, bc)
		results = append(results, r)

		if r.err != nil {
			fmt.Printf("%-38s  %10s  %12s  ERROR: %v\n", bc.label, "-", "-", r.err)
			if *verbose {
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
