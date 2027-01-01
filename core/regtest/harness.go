// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

// Package regtest is a process-based functional test harness for DogeGo on
// the regression-test network (Dogecoin Core CRegTestParams). It builds
// ./cmd/dogego once, runs nodes as subprocesses with temporary datadirs and
// free ports, and drives them over JSON-RPC, in the spirit of Core's
// qa/rpc-tests test_framework.
package regtest

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	rpcUser     = "regtest"
	rpcPassword = "regtest"
	// DefaultTimeout bounds node start-up and sync waits.
	DefaultTimeout = 90 * time.Second
)

var (
	buildOnce sync.Once
	buildBin  string
	buildErr  error
	buildDir  string
)

// ModuleRoot returns the dogego module directory (core/).
func ModuleRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Dir(filepath.Dir(file))
}

// Binary builds ./cmd/dogego once per test process and returns its path.
// DOGEGO_REGTEST_BIN overrides the build with a prebuilt binary.
func Binary() (string, error) {
	buildOnce.Do(func() {
		if p := strings.TrimSpace(os.Getenv("DOGEGO_REGTEST_BIN")); p != "" {
			buildBin = p
			return
		}
		dir, err := os.MkdirTemp("", "dogego-regtest-bin-")
		if err != nil {
			buildErr = err
			return
		}
		buildDir = dir
		out := filepath.Join(dir, "dogego")
		if runtime.GOOS == "windows" {
			out += ".exe"
		}
		cmd := exec.Command("go", "build", "-o", out, "./cmd/dogego")
		cmd.Dir = ModuleRoot()
		if b, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("go build ./cmd/dogego: %v\n%s", err, b)
			return
		}
		buildBin = out
	})
	return buildBin, buildErr
}

// Cleanup removes the temporary build directory. Call from TestMain after m.Run.
func Cleanup() {
	if buildDir != "" {
		_ = os.RemoveAll(buildDir)
	}
}

// FreePort returns a TCP port that was free on 127.0.0.1 a moment ago.
func FreePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// NodeOptions configures one node.
type NodeOptions struct {
	// Wallet enables the built-in wallet (default off, -nowallet).
	Wallet bool
	// ExtraArgs are appended to the dogego node command line (e.g. "-p2mrheight=100").
	ExtraArgs []string
	// Conf holds extra dogecoinconf.json keys merged into the generated config.
	Conf map[string]any
}

// Node is one dogego regtest subprocess.
type Node struct {
	Index   int
	Dir     string // node root (conf, logs, datadir)
	DataDir string
	RPCPort int
	P2PPort int
	Opts    NodeOptions
	RPC     *RPCClient

	f       *Framework
	cmd     *exec.Cmd
	logPath string
	logFile *os.File
	exited  chan struct{}
	exitErr error
}

// Framework owns a set of regtest nodes for one test.
type Framework struct {
	T     testing.TB
	Root  string
	Nodes []*Node
	bin   string
}

// New creates a framework rooted in t.TempDir(); nodes are stopped at cleanup
// and their logs are dumped when the test failed.
func New(t testing.TB) *Framework {
	t.Helper()
	bin, err := Binary()
	if err != nil {
		t.Fatalf("regtest: %v", err)
	}
	f := &Framework{T: t, Root: t.TempDir(), bin: bin}
	t.Cleanup(func() {
		if t.Failed() || os.Getenv("DOGEGO_REGTEST_LOGS") != "" {
			for _, n := range f.Nodes {
				n.DumpLog(200)
			}
		}
		for _, n := range f.Nodes {
			n.kill()
		}
	})
	return f
}

// AddNode allocates a node (datadir, ports) without starting it.
func (f *Framework) AddNode(opts NodeOptions) *Node {
	f.T.Helper()
	i := len(f.Nodes)
	dir := filepath.Join(f.Root, fmt.Sprintf("node%d", i))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		f.T.Fatal(err)
	}
	rp, err := FreePort()
	if err != nil {
		f.T.Fatal(err)
	}
	pp, err := FreePort()
	if err != nil {
		f.T.Fatal(err)
	}
	n := &Node{
		Index:   i,
		Dir:     dir,
		DataDir: filepath.Join(dir, "data"),
		RPCPort: rp,
		P2PPort: pp,
		Opts:    opts,
		f:       f,
		logPath: filepath.Join(dir, "stdout.log"),
	}
	n.RPC = NewRPCClient(n.RPCAddr(), rpcUser, rpcPassword)
	f.Nodes = append(f.Nodes, n)
	return n
}

// StartNodes adds and starts count nodes with the same options.
func (f *Framework) StartNodes(count int, opts NodeOptions) []*Node {
	f.T.Helper()
	out := make([]*Node, 0, count)
	for i := 0; i < count; i++ {
		n := f.AddNode(opts)
		n.Start()
		out = append(out, n)
	}
	return out
}

// RPCAddr is the node JSON-RPC listen address.
func (n *Node) RPCAddr() string { return "127.0.0.1:" + strconv.Itoa(n.RPCPort) }

// P2PAddr is the node P2P listen address.
func (n *Node) P2PAddr() string { return "127.0.0.1:" + strconv.Itoa(n.P2PPort) }

// ChainDir is the per-network chain directory (<datadir>/regtest).
func (n *Node) ChainDir() string { return filepath.Join(n.DataDir, "regtest") }

func (n *Node) writeConf() (string, error) {
	conf := map[string]any{
		"network":           "regtest",
		"datadir":           n.DataDir,
		"rpc_user":          rpcUser,
		"rpc_password":      rpcPassword,
		"nowebui":           true,
		"nobrowser":         true,
		"no_tls":            true,
		"nowallet":          !n.Opts.Wallet,
		"mine":              false,
		"firewall":          "never",
		"upnp":              "disable",
		"update_check":      false,
		"dnsseed_lookup":    false,
		"fixedseeds":        false,
		"analytics_sidecar": false,
		"p2p_connectivity":  "classic",
	}
	for k, v := range n.Opts.Conf {
		conf[k] = v
	}
	b, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		return "", err
	}
	p := filepath.Join(n.Dir, "dogecoinconf.json")
	return p, os.WriteFile(p, b, 0o600)
}

// Args returns the command line used to start the node (plus extra).
func (n *Node) Args(extra ...string) []string {
	args := []string{
		"node",
		"-network", "regtest",
		"-datadir", n.DataDir,
		"-rpc", n.RPCAddr(),
		"-port", strconv.Itoa(n.P2PPort),
		"-nowebui", "-nobrowser", "-notls",
		"-mine=false",
		"-dnsseed=false",
		"-firewall", "never",
		"-upnp", "disable",
		"-p2p", "classic",
		"-printtoconsole",
	}
	if !n.Opts.Wallet {
		args = append(args, "-nowallet")
	}
	args = append(args, n.Opts.ExtraArgs...)
	args = append(args, extra...)
	return args
}

// Start launches the node and waits for RPC. extra args apply to this start only.
func (n *Node) Start(extra ...string) {
	n.f.T.Helper()
	if err := n.StartE(extra...); err != nil {
		n.DumpLog(80)
		n.f.T.Fatalf("node%d start: %v", n.Index, err)
	}
}

// StartE is Start returning an error instead of failing the test.
func (n *Node) StartE(extra ...string) error {
	if n.cmd != nil {
		return fmt.Errorf("node%d already running", n.Index)
	}
	confPath, err := n.writeConf()
	if err != nil {
		return err
	}
	lf, err := os.OpenFile(n.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprintf(lf, "\n===== start %s =====\n", time.Now().Format(time.RFC3339))
	cmd := exec.Command(n.f.bin, n.Args(extra...)...)
	cmd.Dir = n.Dir
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Env = append(os.Environ(),
		"DOGECOINCONF="+confPath,
		"DOGEGO_NO_TLS=1",
		"DOGEGO_SHRINCS_GUARD_DIR="+filepath.Join(n.f.Root, "shrincs-reservations"),
		"HOME="+n.Dir, // keep user config / TLS / autostart state out of the test
	)
	if err := cmd.Start(); err != nil {
		lf.Close()
		return err
	}
	n.cmd = cmd
	n.logFile = lf
	n.exited = make(chan struct{})
	go func(c *exec.Cmd, done chan struct{}) {
		n.exitErr = c.Wait()
		close(done)
	}(cmd, n.exited)
	return n.WaitForRPC(DefaultTimeout)
}

// WaitForRPC polls getblockcount until the node answers.
func (n *Node) WaitForRPC(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		select {
		case <-n.exited:
			return fmt.Errorf("node%d exited during start-up: %v", n.Index, n.exitErr)
		default:
		}
		var h int64
		if err := n.RPC.Call(&h, "getblockcount"); err == nil {
			return nil
		} else {
			last = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("node%d RPC not ready after %s: %v", n.Index, timeout, last)
}

// Running reports whether the subprocess is alive.
func (n *Node) Running() bool {
	if n.cmd == nil {
		return false
	}
	select {
	case <-n.exited:
		return false
	default:
		return true
	}
}

// Stop asks the node to shut down via the stop RPC and waits for exit.
func (n *Node) Stop() {
	n.f.T.Helper()
	if err := n.StopE(DefaultTimeout); err != nil {
		n.f.T.Fatalf("node%d stop: %v", n.Index, err)
	}
}

// StopE is Stop returning an error. The process is killed after timeout.
func (n *Node) StopE(timeout time.Duration) error {
	if n.cmd == nil {
		return nil
	}
	_ = n.RPC.Call(nil, "stop")
	var err error
	select {
	case <-n.exited:
	case <-time.After(timeout / 2):
		_ = n.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-n.exited:
		case <-time.After(timeout / 2):
			_ = n.cmd.Process.Kill()
			<-n.exited
			err = fmt.Errorf("node%d did not exit within %s; killed", n.Index, timeout)
		}
	}
	n.cmd = nil
	if n.logFile != nil {
		n.logFile.Close()
		n.logFile = nil
	}
	return err
}

func (n *Node) kill() {
	if n.cmd == nil {
		return
	}
	if err := n.StopE(30 * time.Second); err != nil {
		n.f.T.Logf("%v", err)
	}
}

// Restart stops the node and starts it again on the same datadir with extra args.
func (n *Node) Restart(extra ...string) {
	n.f.T.Helper()
	n.Stop()
	n.Start(extra...)
}

// DumpLog writes the last lines of the node's stdout/stderr and debug.log to the test log.
func (n *Node) DumpLog(lines int) {
	for _, p := range []string{n.logPath, filepath.Join(n.ChainDir(), "debug.log")} {
		tail, err := tailFile(p, lines)
		if err != nil {
			continue
		}
		n.f.T.Logf("----- node%d %s (last %d lines) -----\n%s", n.Index, filepath.Base(p), lines, tail)
	}
}

func tailFile(path string, lines int) (string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer fh.Close()
	var ring []string
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		ring = append(ring, sc.Text())
		if len(ring) > lines {
			ring = ring[1:]
		}
	}
	return strings.Join(ring, "\n"), sc.Err()
}

// ---- convenience RPC wrappers ----

// Call invokes an RPC and fails the test on error.
func (n *Node) Call(out any, method string, params ...any) {
	n.f.T.Helper()
	if err := n.RPC.Call(out, method, params...); err != nil {
		n.f.T.Fatalf("node%d %v", n.Index, err)
	}
}

// BlockCount returns getblockcount.
func (n *Node) BlockCount() int64 {
	n.f.T.Helper()
	var h int64
	n.Call(&h, "getblockcount")
	return h
}

// BestBlockHash returns getbestblockhash.
func (n *Node) BestBlockHash() string {
	n.f.T.Helper()
	var s string
	n.Call(&s, "getbestblockhash")
	return s
}

// Generate mines nblocks to addr with generatetoaddress and returns the block hashes.
func (n *Node) Generate(nblocks int, addr string) []string {
	n.f.T.Helper()
	var hashes []string
	n.Call(&hashes, "generatetoaddress", nblocks, addr)
	if len(hashes) != nblocks {
		n.f.T.Fatalf("node%d generatetoaddress %d returned %d hashes", n.Index, nblocks, len(hashes))
	}
	return hashes
}

// GenerateAuxPow mines nblocks merge-mined blocks (generatetoaddress auxpow=1).
func (n *Node) GenerateAuxPow(nblocks int, addr string) []string {
	n.f.T.Helper()
	var hashes []string
	n.Call(&hashes, "generatetoaddress", nblocks, addr, 1000000, 1)
	return hashes
}

// RawMempool returns getrawmempool txids.
func (n *Node) RawMempool() []string {
	n.f.T.Helper()
	var ids []string
	n.Call(&ids, "getrawmempool")
	return ids
}

// SendRawTransaction broadcasts raw hex and returns the txid.
func (n *Node) SendRawTransaction(rawHex string) (string, error) {
	var id string
	err := n.RPC.Call(&id, "sendrawtransaction", rawHex)
	return id, err
}

// PeerCount returns getconnectioncount.
func (n *Node) PeerCount() int {
	n.f.T.Helper()
	var c int
	n.Call(&c, "getconnectioncount")
	return c
}

// ---- multi-node helpers ----

// WaitFor polls cond every 250ms until it returns true or timeout elapses.
func WaitFor(timeout time.Duration, cond func() bool) error {
	deadline := time.Now().Add(timeout)
	for {
		if cond() {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timeout")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// WaitFor fails the test when cond does not become true within timeout.
func (f *Framework) WaitFor(what string, timeout time.Duration, cond func() bool) {
	f.T.Helper()
	if err := WaitFor(timeout, cond); err != nil {
		f.T.Fatalf("timed out after %s waiting for %s", timeout, what)
	}
}

// ConnectNodes makes a dial b (addnode onetry) and waits until this one
// connection is handshaked on both ends. It matches the connection by
// address, not by a peer count: other short-lived connections (the header
// fork election probe, the wallet broadcaster's extra dial) can open and
// close at any time and make a count wrong.
func (f *Framework) ConnectNodes(a, b *Node) {
	f.T.Helper()
	// RPC starts before P2P. Wait for both connection managers before dialing.
	var na, nb int
	f.WaitFor("P2P ready on both nodes", DefaultTimeout, func() bool {
		return a.RPC.Call(&na, "getconnectioncount") == nil && b.RPC.Call(&nb, "getconnectioncount") == nil
	})
	before := map[string]bool{}
	var peers []map[string]any
	if b.RPC.Call(&peers, "getpeerinfo") == nil {
		for _, p := range peers {
			addr, _ := p["addr"].(string)
			before[addr] = true
		}
	}

	if err := a.RPC.Call(nil, "addnode", b.P2PAddr(), "onetry"); err != nil {
		// Fall back to a persistent addnode when onetry is unavailable.
		a.Call(nil, "addnode", b.P2PAddr(), "add")
	}
	f.WaitFor(fmt.Sprintf("node%d <-> node%d connection", a.Index, b.Index), DefaultTimeout, func() bool {
		return f.linked(a, b, before)
	})
}

// linked reports whether a has a handshaked outbound peer at b's P2P address
// and b has the matching handshaked inbound peer. The inbound peer is found
// by the local address of a's connection (DogeGo addrlocal, addrbind in
// newer Core). Dogecoin Core 1.14 has no addrbind, leaves addrlocal empty for
// a 127.0.0.1 peer and otherwise fills it from the peer's version message.
// So when no peer of b has that address, the inbound peer is a handshaked
// one that b did not have before the dial (before holds b's peer addresses).
// a's side is already handshaked then, so the connection exists.
func (f *Framework) linked(a, b *Node, before map[string]bool) bool {
	handshaked := func(p map[string]any) bool {
		v, ok := p["version"].(float64)
		return ok && v > 0
	}
	var outs []map[string]any
	if err := a.RPC.Call(&outs, "getpeerinfo"); err != nil {
		return false
	}
	out := false
	var locals []string
	for _, p := range outs {
		if addr, _ := p["addr"].(string); addr != b.P2PAddr() || !handshaked(p) {
			continue
		}
		if in, _ := p["inbound"].(bool); in {
			continue
		}
		out = true
		local, _ := p["addrbind"].(string)
		if local == "" {
			local, _ = p["addrlocal"].(string)
		}
		if local != "" {
			locals = append(locals, local)
		}
	}
	if !out {
		return false
	}
	var ins []map[string]any
	if err := b.RPC.Call(&ins, "getpeerinfo"); err != nil {
		return false
	}
	for _, p := range ins {
		addr, _ := p["addr"].(string)
		for _, l := range locals {
			if addr == l && handshaked(p) {
				return true
			}
		}
	}
	for _, p := range ins {
		addr, _ := p["addr"].(string)
		if in, _ := p["inbound"].(bool); in && !before[addr] && handshaked(p) {
			return true
		}
	}
	return false
}

// DisconnectNodes drops the connection from a to b (disconnectnode, addnode remove).
func (f *Framework) DisconnectNodes(a, b *Node) {
	f.T.Helper()
	_ = a.RPC.Call(nil, "addnode", b.P2PAddr(), "remove")
	_ = a.RPC.Call(nil, "disconnectnode", b.P2PAddr())
	f.WaitFor(fmt.Sprintf("node%d / node%d disconnect", a.Index, b.Index), DefaultTimeout, func() bool {
		return a.PeerCount() == 0 && b.PeerCount() == 0
	})
}

// SyncBlocks waits until all nodes report the same best block hash.
func (f *Framework) SyncBlocks(nodes ...*Node) {
	f.T.Helper()
	if len(nodes) == 0 {
		nodes = f.Nodes
	}
	var last []string
	err := WaitFor(DefaultTimeout, func() bool {
		last = last[:0]
		for _, n := range nodes {
			var h string
			if err := n.RPC.Call(&h, "getbestblockhash"); err != nil {
				return false
			}
			last = append(last, h)
		}
		for _, h := range last[1:] {
			if h != last[0] {
				return false
			}
		}
		return true
	})
	if err != nil {
		f.T.Fatalf("SyncBlocks timed out; best hashes %v", last)
	}
}

// SyncMempools waits until all nodes have the same set of mempool txids.
func (f *Framework) SyncMempools(nodes ...*Node) {
	f.T.Helper()
	if len(nodes) == 0 {
		nodes = f.Nodes
	}
	var sets [][]string
	err := WaitFor(DefaultTimeout, func() bool {
		sets = sets[:0]
		for _, n := range nodes {
			var ids []string
			if err := n.RPC.Call(&ids, "getrawmempool"); err != nil {
				return false
			}
			sets = append(sets, ids)
		}
		return sameSet(sets)
	})
	if err != nil {
		f.T.Fatalf("SyncMempools timed out; mempools %v", sets)
	}
}

func sameSet(sets [][]string) bool {
	if len(sets) == 0 {
		return true
	}
	want := map[string]bool{}
	for _, id := range sets[0] {
		want[id] = true
	}
	for _, s := range sets[1:] {
		if len(s) != len(want) {
			return false
		}
		for _, id := range s {
			if !want[id] {
				return false
			}
		}
	}
	return true
}
