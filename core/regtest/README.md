# Regtest functional tests

`dogego -network regtest` runs Dogecoin Core 1.14's regression-test chain
(`CRegTestParams`): magic `fa bf b5 da`, P2P port 18444, RPC port 18332,
genesis `3d2160a3…73a5`, powLimit `0x7fff…ff` (nBits `0x207fffff`), digishield
from height 10, AuxPoW required from height 20 (chain ID 0x62), halving every
150 blocks, coinbase maturity 60, BIP9 window 720 / threshold 540, no seeds and
`fRequireStandard=false`. Blocks are mined on demand with `generate` /
`generatetoaddress` (optional 4th argument `auxpow=1` mines merge-mined blocks
the way Core's `CAuxPow::initAuxPow` does).

This package is a process-based harness in the spirit of Core's
`qa/rpc-tests/test_framework`: it builds `./cmd/dogego` once, runs each node as
a subprocess with a temporary datadir, a generated `dogecoinconf.json`
(`DOGECOINCONF`) and free ports, and talks to it over JSON-RPC.

## Running

### Windows with Docker Desktop

When Windows blocks unsigned Go test executables, run these PowerShell
commands from `core` with Docker Desktop in Linux container mode.
The first run downloads the pinned Go image and dependencies. Tests run
without external networking and mount the source read-only. Docker volumes
`dogego-test-mod` and `dogego-test-build` cache modules and builds.

```powershell
.\scripts\test-migration.ps1
.\scripts\test-migration.ps1 -Offline -Regtest
```

The first command tests consensus, RPC, node and migration record packages.
The second runs P2MR and PSTB functional tests. Omit `-Offline` to refresh
dependencies. Use `-Run` to select a Go test name.

### Native Go

```
cd core
go test -tags regtest -count=1 -timeout 15m -v -run '^TestPSTB' ./regtest
make regtest                        # all tests
make regtest REGTEST_RUN=Reorg      # a subset (go test -run)
go test -tags regtest ./regtest/ -count=1 -v
```

The tests carry the `regtest` build tag, so a plain `go test ./...` skips them.
Set `DOGEGO_REGTEST_BIN=/path/to/dogego` to reuse a prebuilt binary and
`DOGEGO_REGTEST_LOGS=1` to print node logs even when tests pass (they are always
printed for a failing test).

## API

```go
f := regtest.New(t)                              // nodes stop at t.Cleanup
a, b := f.StartNodes(2, regtest.NodeOptions{})[0], ...
n := f.AddNode(regtest.NodeOptions{Wallet: true, ExtraArgs: []string{"-p2mrheight=100"}})
n.Start("-acceptnonstdtxn=false")               // per-start extra flags
n.Restart(); n.Stop()

k := regtest.DeterministicKey(1)                 // fixed key: k.Address, k.WIF, k.PkScript()
n.Generate(101, k.Address); n.GenerateAuxPow(2, k.Address)
tx, rawHex, _ := regtest.BuildSignedP2PKH(ins, outs, 0)   // P2PKH spend, SIGHASH_ALL
n.SendRawTransaction(rawHex)

f.ConnectNodes(a, b); f.DisconnectNodes(a, b)
f.SyncBlocks(); f.SyncMempools()
f.WaitFor("what", timeout, func() bool { ... })
n.Call(&out, "getblockchaininfo")                // any RPC; n.RPC.CallRaw for raw JSON
regtest.SolveAuxBlock(hash, bits)                // auxpow hex for createauxblock/submitauxblock
```

`NodeOptions.ExtraArgs` (and `Start(extra...)`) pass arbitrary flags to
`dogego node`; `NodeOptions.Conf` adds `dogecoinconf.json` keys.

## Known differences from Core regtest

- `getchaintips` lists only the active chain; DogeGo keeps no side-branch block
  index. Reorgs happen when a peer announces a longer header chain.
- `invalidateblock` disconnects and drops the blocks; `reconsiderblock`
  reconnects them from an in-memory stash only while they still extend the
  active tip.
- Like Core, transactions returned to the mempool by a reorg are not
  re-announced to peers.
