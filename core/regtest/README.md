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

```
cd core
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

## P2MR and PMKB tests

`p2mr_test.go` starts nodes with `-p2mrheight=120 -acceptnonstdtxn=false`
(DIP-P2MR, [DIP-0360](../DIPs/dip-0360.md)). `pmkb_test.go` adds
`-pmkbheight=140` (DIP-PMKB, [DIP-0327](../DIPs/dip-0327.md); record delay 10
blocks) and runs a P2MR-only node beside it, fed with `submitblock`, to show
that every PMKB-valid block and the PMKB-invalid candidates still pass the
earlier rules (two-stage soft fork).

| Test | Covers |
|------|--------|
| `TestPMKBEndToEnd` | records via `createpmkbrecord` (compressed + uncompressed keys, repeated key), dedicated and coinbase publication, `getpmkbproof`, pending legacy payment and child removed at activation, P2PKH output and payout ban, delay boundary, invalid sweeps (missing signer, bad SHRINCS signature, mixed inputs, no sweep), stateless fee bump, mining, second-sweep rejection |
| `TestPMKBOlderRecordPreference` | older-record relay rule in both arrival orders; a miner can still include the other sweep |
| `TestPMKBReorg` | a shallow reorg keeps the sweep, a reorg past the record removes it |
| `TestPMKBRelay` | `NODE_PMKB`, `-pmkbrelay=0`, P2MR-only peer declines sweeps, PMKB relay, wallet rebroadcast to a new PMKB peer |
| `TestPMKBBudget` | stateless sweeps of 560 inputs (40,000 units, accepted) and 561 inputs (40,070, rejected) |

After PMKB activation `generatetoaddress` needs a P2SH or P2MR payout address.

## Joint P2MR and migration checks

From `core`, run `go test -tags regtest -count=1 -timeout 18m -v -run '^Test(PMKB|P2MR)' ./regtest`.
Use an isolated temporary `DOGEGO_SHRINCS_GUARD_DIR` for tests only.
The migration tests exercise an independent software signer, proof selection,
activation, maturity, reorgs, relay and budget limits. They do not require
a physical signing device. See [wallet RPC migration](../DIPs/dip-0327.md#external-signing).
