# DogeGo JSON-RPC guide

**Live catalog:** run the node and open the dashboard **Docs** tab, Features section (searchable table from `SupportedMethods()` + `help.go`), or call RPC `help`.

**Specification:** [Dogecoin Core RPC](https://github.com/dogecoin/dogecoin/blob/master/doc/bitcoin-api.md) is the behavioral reference; DogeGo implements a **subset** with documented gaps ([INTENTIONAL_DIFFERENCES.md](INTENTIONAL_DIFFERENCES.md), [ROADMAP.md](../ROADMAP.md)).

## Connection

See [INTEGRATION.md](INTEGRATION.md) for HTTP auth, ports, batching, and client examples.

| Network | JSON-RPC | Inbound P2P (default; override with `"port"`) |
|---------|----------|-------------|
| Mainnet (`"network": "mainnet"`) | `127.0.0.1:22555` | **22556** |
| Reboot testnet (`"network": "testnet"`) | `127.0.0.1:44555` | **44556** |
| Regtest (`"network": "regtest"`) | `127.0.0.1:18332` | **18444** |

Defaults match Dogecoin Core. Optional `"port"` / DGR ports: [OPERATOR.md](OPERATOR.md) § Custom P2P and DGR ports. The Console tab does not need HTTP RPC enabled.

**Tutorial (Web UI Console + curl + PowerShell):** [RPC_CONSOLE_TUTORIAL.md](RPC_CONSOLE_TUTORIAL.md) - step-by-step Console usage, LAN `addnode`, and links to the full method cookbook (`GET /api/rpc/cookbook`).

## Workflow index

Each subsection will grow **copy-paste examples** (ROADMAP Phase 12). Today: method names + one-line help in the UI.

### Regtest witness RPCs

With `-p2mrheight=120`, use `getp2mrinfo` for next-block status (`unscheduled`, `scheduled`, `active`), `getnewp2mraddress "B" false` to create a stateless address, `listp2mraddresses` to inspect entries and `signp2mrtransaction "HEX" null {"stateless":true}` for a one-call recovery override using the UTXO set.

**Regtest only.** [DIP-0360](../DIPs/dip-0360.md) keys in `p2mr_wallet.json` are plaintext even when the main wallet is encrypted or locked. Protect backups separately.

### Pre-signed Transaction Binding (PSTB)

This branch implements PSTB (`DIP-PSTB.md`) on regtest, in the handover form. The old keys first sign a template T0: the legacy inputs and exactly one output, which pays the migration address. They sign with ALL|ANYONECANPAY (0x81), so each signature covers its own input and that one output. The record commits to the signed T0. This proves the old keys agreed before the commitment was made. The sweep is T0 plus the commitment input, signed by the migration key. Nothing is picked at release. Use a fresh data directory and matching two-phase peers. Mainnet and testnet are unscheduled. Never reuse old records, schedules or signing positions. For example, run `-network=regtest -p2mrheight=117 -pstbcommitheight=118 -pstbheight=130`. Set both PSTB heights together. Preparation must start after P2MR and last at least ten regtest blocks. Allow extra time for confirmation. The node saves all three heights in `pstb-heights` under the regtest chain directory. On restart it rejects changed or missing heights. This local check cannot enforce the schedule on other peers.

This regtest profile enforces BIP68 relative locks and BIP147 NULLDUMMY from the first P2MR block (117 in this example). Both PSTB phases inherit those rules. Every sweep requires strict DER and hash type `0x81` (ALL|ANYONECANPAY) on every legacy input, even before ordinary BIP66 activation.

`getpstbinfo` reports the rules for the **next block**. At `commit_height` (118), d6 commitments are protected and ordinary P2PKH payments continue. At `height` (130), sweeps become mandatory for P2PKH inputs and new P2PKH outputs are forbidden, including change and mining rewards. A commitment confirmed in block 119 can migrate in block 130. One confirmed in 125 waits until 135.

1. Prepare exact P2PKH coins and separate sponsorship funds. Check both heights on all peers. Wait for the first preparation block to confirm before signing or funding. Seeing `commit_active_next_block` alone is too early. Switch mining payouts and change away from P2PKH before the mandatory block.
2. Call `createpstbrecord inputs signer migration_address` with a policy B key of this wallet. A fresh key is best for privacy. One key may also serve many records, even templates with the same output value: each sweep needs its own release signature. The optional `stateful` field (true or false) must match the key; the wallet never changes the mode of a key or moves its stateful position here. Supply `pubkeys` in the signer object. The template T0 has the legacy inputs and one output to the migration address. `output_koinu` (integer base units) is the value of that output. The default is the sum of the legacy inputs, so the commitment value becomes the fee. The commitment may hold any positive value. For an external migration key include `pq_key`. The first call returns `unsigned_tx`, `ecdsa_digests` and `prevouts`. Check locktime equal to the mandatory height minus one, sequence `0xfffffffe` on every legacy input, and the output script and value. Sign each digest with ALL|ANYONECANPAY (0x81). Never postpone the mandatory height after signing. Call again with `ecdsa_signatures` in input order, using low-S DER hex without the trailing hash type. The second call returns the record, `template_txid` and `funding_address`. Every record is refundable by the migration key; the [refund](#delayed-refunds) always pays the migration address. The result shows `refund_min_funding_koinu`, the smallest commitment value that can still pay for a refund at today's fee floor. Independently check all ordered prevouts, birth heights and the network. `legacy_koinu` is the sum of the legacy inputs. The publisher pays a separate transaction fee.
3. Back up the record and the migration key. The wallet saves the signed T0. Keep it private until the sweep: it can only pay the migration address, but it does not expire.
4. Pay any positive amount to the exact returned `funding_address` or `scriptPubKey` in a separate transaction. A sponsor may fund this output. The sponsor does not get this value back: the sweep spends it, and a refund pays it to the migration address. The sweep fee is the legacy inputs plus the commitment value minus `output_koinu`, so fund enough for the fee. Changing the legacy inputs or the output needs a new T0 and a new record. The old commitment can be refunded after the refund delay.
5. After confirmation, call `getpstbanchor {"txid":"FUNDING_TXID","vout":0,"record":"RECORD_HEX"}` with the actual output index. A wallet that has not saved the record must add `pq_key` (the 48-byte migration key) to this object. The returned `anchor` always holds it. Check the amount and `matures_at`. This is the later of the mandatory height and `csv_height`, subject to any additional coinbase wait. The record delay alone is ten regtest blocks. No transaction index or Merkle proof is needed for this lookup.
6. Call `createpstbsweep inputs signer anchor` with identical legacy inputs and public keys and the returned `anchor` object. There are no outputs to pick. The sweep is the saved T0 plus the commitment as the final input, and the migration key signs the release. The one output and its value cannot change. The fee is the legacy inputs plus funding minus the output (`fee_koinu`). To pay a higher fee, fund a new commitment for the same record with more value, or pay with a child (`createpstbcpfp`). Only one sweep can confirm. To sign the release externally, also set `prepare` to true in the signer object, verify the complete transaction and release digest, then replace `prepare` with `shrincs_signature`. To prepare before maturity, pass `{"offline":true}` as the fourth argument and protect the signed bytes. The anchor picks the funding outpoint. Each funding gets its own release signature. The wallet saves it with the funding; asking again for the same funding returns the same bytes (`reused_signature`) and uses no new stateful position. When a stateful key has no positions left, the call fails before signing; pass `{"stateless":true}`.
7. Use `sendrawtransaction` at maturity or `schedulepstbsweeps [signed_hex,...]` with broadcasting enabled. Group disjoint batches sharing a key. Check `listpstbschedules` after a reorg. An orphaned commitment cannot authorize release. A new funding outpoint for the same record needs only another release signature from the migration key; the legacy signatures stay valid. Cancelling a schedule cannot retract a broadcast.

Before funding, inspect `recovery` in the record. It reports the fallback `stateless_weight`, `stateless_vsize` and `stateless_template_fee_koinu`. If `stateless_standard_weight` is false, split the batch or arrange a compatible relay path. The size is exact, because T0 is already signed. Fund the commitment so the fee is at least `stateless_template_fee_koinu`, or account for package fees. These checks cover size and the current template floor only. Each 0x81 preimage is one chunk, so a sweep costs 750 + n (stateless) or 200 + n (stateful). The 40,000 budget would allow 39,250 legacy inputs, but the 1 MB block size binds first (about 6,700 legacy inputs). Relay weight policy binds earlier.

Protect the plaintext regtest files `pstb_wallet_records.json`, `pstb_wallet_sweeps.json` and `p2mr_wallet.json`. The metadata RPC `listpstbrecords` omits signed bytes. It lists every funding of each record: `txid`, `vout`, `amount`, `confirmation_height`, `maturity_height`, `refund_height`, `status`, `can_sweep` and `can_refund`. The record `status` tells whether its legacy coins are still unspent. After another sweep spends them, the unused fundings stay refundable. By default it scans the UTXO set for new fundings and saves their outpoints; pass `false` to skip the scan.

#### Delayed refunds

Check `getpstbinfo.refund_delay` on every regtest peer. A refund can mature during a long preparation window. Its delay runs from confirmation independently of the mandatory height. Every commitment has the 80-byte body `C || P`: the record hash C and the 48-byte migration key P. The root R of the migration address is PolicyB(P); it is not stored. The witness of the commitment input is `[signature, body, d7]`. Older bodies (40 and 72 bytes) and the old 4-item witness are invalid. The refund locktime is free: the refund signature covers it.

1. The migration key signs the refund, and the refund pays only to the migration address (`52 20 R`). Nothing must be chosen at `createpstbrecord`.
2. Back up the migration key and the exact anchor object below. Never give the publisher your private signing keys.
3. Query `getpstbanchor` with that object. `matures_at` is the sweep height. `refund_at` is the first possible refund block. Regtest delays are 10 and 300 blocks respectively. Coinbase maturity also applies.
4. If abandoning the migration, cancel automatic sweep submission before refunding. A broadcast sweep can still confirm. When the next block qualifies, call `createpstbrefund anchor fee_koinu`. This only signs. Inspect the returned hex, fee and destination before using `sendrawtransaction`. The local signer uses stateless SHRINCS. No other wallet coins are selected.

Example anchor and refund request for a 0.10 DOGE commitment, expressed as a JSON-RPC method and parameters.

```json
{
  "method": "createpstbrefund",
  "params": [
    {"txid":"FUNDING_TXID","vout":0,"record":"RECORD_HEX","pq_key":"PQ_KEY_HEX"},
    2000000
  ]
}
```

The fee is 0.02 DOGE. The single output pays 0.08 DOGE to the migration address. Funding preflight reserves room for a stateless signature, current local relay and block template floors, and a spendable return. Fees can change. Check `template_fee_koinu` and `below_template_fee` on the signed result. Mempool acceptance alone does not guarantee mining.

When the migration key is not in this wallet, add a third parameter `{"pq_key":"PUBLIC_KEY_HEX","prepare":true}`. Independently verify the network, body, outpoint, UTXO, recipient, fee and `refund_digest`. Repeat with `{"pq_key":"PUBLIC_KEY_HEX","shrincs_signature":"SIGNATURE_HEX"}`. A stateful external signature uses one signing position of the migration key: never reuse that position for a sweep. The local signer uses a stateless signature and uses no position.

Preparation quotes `stateless_relay_fee_koinu` and `stateless_template_fee_koinu` for a 1,561 vB refund. It allows a smaller fee if a shorter stateful signature could fit. Finalization uses the submitted signature's actual size and rechecks the current local relay floor and soft dust fee. Changing the fee requires a fresh signature.

A refund consumes only the funding UTXO. Neither path expires. After both mature, the first confirmed spend wins. Recheck the outpoint and height after a reorganization. The holder of the migration key can end the sweep opportunity once eligible. There is no automatic payout.

When a commitment is missing or already spent, `listpstbschedules` returns `null` for `first_height`. Check the group status and the funding outpoint before taking further action.

#### If a schedule update fails

The wallet pauses automatic sweeps for the rest of the session if it cannot save a schedule change. If cancellation fails, the old payment may still be scheduled on disk. Restart with `-walletbroadcast=0`, use `listpstbschedules` to check the saved groups, and retry any cancellation. Confirm the saved state before enabling broadcasts. A transaction already sent to peers can still confirm.

#### Legacy key migration safety

A sweep shows every legacy public key it spends. Any other coin of the same key is then at risk, even if it was never part of a plan. This wallet checks this before it signs or sends. These checks are wallet policy only: nodes still accept every valid sweep, and the migration lock does not stop another wallet that holds the same key.

A legacy key covers two addresses: the compressed and the uncompressed P2PKH form. The wallet looks up both forms in the UTXO set and keeps the result until the tip, the wallet keys or an import or rescan changes it. It does not scan the whole chain on every call. A key known only by its address has an unknown public key, so its coverage and exposure are `unknown`.

- `getlegacymigrationinfo` gives a summary for all legacy keys of the wallet: how many coins and how much of the amount are covered by an active plan (`coverage_percent` is by amount, rounded down), the exposure status and every group.
- `inspectpstbcoverage {keys|inputs|records, plan, migration_address, exclude, max_inputs}` reports one or more keys. Picking one coin selects all coins of its key. With `plan` it splits every eligible coin into batches that fit the standard weight, the P2MR verification budget and the sigop limit, and shows the `createpstbrecord` arguments for each batch. Batches are sized for a stateless release signature, so a stateful key can always fall back to it.
- `preparepstbgroup "migration_address" {keys|inputs|records, exclude, group_id, max_fee_koinu, confirm_fee, sign}` makes a group: it plans, signs each template with the wallet keys and saves the group with a migration lock on its coins. For an external signer pass `"sign":false`, sign each returned batch with `createpstbrecord`, then call again with `records`. With `group_id` it adds batches for new coins and replaces the old group. If the node stops after it signed some batch records but before it saved the group, `getlegacymigrationinfo` lists them in `pending_records`; the next call with the same keys and address takes them back (`recovered_records`), so no coin gets a second record.
- `listpstbgroups`, `getpstbgroup "group_id"` show status, batches, fundings, fees and the reasons that block release. Signed bytes are never shown.
- `releasepstbgroup "group_id" {dry_run, auto, allow_incomplete, confirm_fee, max_fee_koinu, funding}` releases only when `blocking_reasons` is empty. It signs and saves every sweep first, checks each one with the mempool acceptance test and sends them together. If any check fails on the first release, nothing is sent. `dry_run` stops before sending. `auto` lets the scheduler release when ready. A group in `reorg_pending` sends the same saved sweeps again, once no other check blocks (for example not below H_S or before the commitment matures). A sweep whose txid the wallet never saved (for example after restoring an older backup) still counts as confirmed when a commitment of its record was spent before its refund height, since only that record's sweep can spend it.
- `cancelpstbgroup "group_id"` removes only this group's lock references.

Coverage is `complete` when every known coin of every key is in an active plan, `incomplete` when a coin is left out, and `unknown` when the wallet is not synced, still scanning, has pruned history or does not know the public key. Each left-out coin has a reason: `excluded`, `unconfirmed`, `locked_by_user`, `watch_only` or `not_in_plan`. When coverage is not complete the result shows: "This migration does not cover all known coins controlled by the same legacy key. Releasing it may expose the remaining coins."

Exposure is `known_exposed` once the wallet has seen a transaction that showed the key (a wallet spend, the mempool or a released sweep). This evidence is saved and never cleared, also after a reorg or an abandoned transaction. `no_known_exposure` only means no exposure in the history this wallet has.

The blocking reasons, in order, are `not_synced`, `scan_incomplete`, `pruned_history`, `pubkey_unknown`, `coverage_incomplete`, `coverage_unknown`, `no_group`, `cancelled`, `conflicted`, `reorg_pending`, `nothing_to_release`, `batch_unfunded`, `funding_immature`, `activation_not_reached`, `coinbase_immature`, `input_not_older`, `template_missing`, `signing_capacity` and `fee_limit`. DogeGo reports a template over the size or cost limit as `template_missing`, a migration key that is not in this wallet as `signing_capacity`, and a fee above `-maxtxfee` or an unexpectedly high fee that was not confirmed as `fee_limit`. The wallet picks the funding you chose (`funding`), else the oldest mature one, else the oldest usable one. The rules match the shared fixture `wallet-vectors/coverage/pstb-coverage.json`.

The existing single-sweep RPCs run the same check by default. `createpstbsweep` refuses when a key of this wallet has a known coin in no active plan, or its coverage is unknown; pass `{"allow_incomplete":true}` in the options object to go on. `schedulepstbsweeps` takes the same option as a second argument, and the scheduler then pauses a schedule when a new coin of its keys arrives. `createpstbrefund` takes `{"allow_incomplete":true}` as a fourth argument; it refuses a funding whose sweep is in the mempool or that is the chosen funding of an active group. The result of each call has an `lkms` object that shows `override` when the option was used. For a key that is not in this wallet (an external signer) the wallet cannot see its other coins: coverage is `unknown` and it only warns. Raw transaction RPCs are not checked.

Coin selection (`fundrawtransaction`, `sendtoaddress`, the send page) never uses a coin under a migration lock, nor any coin of a key in an active group, and never sends change to such a key. An explicit input that would show a protected key is refused unless `allow_pstb_key_reveal` is true. `createpstbrecord` alone takes no lock; use a group for that. The state is in the plaintext regtest file `pstb_wallet_lkms.json`; back it up with the other PSTB files.

### Chain & sync

| Workflow | Methods | DogeGo notes |
|----------|---------|--------------|
| Tip / height | `getblockchaininfo`, `getblockcount`, `getbestblockhash`, `getinfo`, `getmininginfo` | `blocks` = contiguous bodies; `headers` may run ahead during IBD; deprecated `getinfo` includes sync fields |
| Sync / IBD | `getblockchaininfo` (`dogego_*` fields) | `verificationprogress` = body coverage; `dogego_tx_verification_progress` = Core tx curve (mainnet); `initialblockdownload` uses bodies, `nMinimumChainWork`, and `-maxtipage`; `dogego_sync_eta`, `dogego_sync_status`, `dogego_blocks_behind_headers`, `dogego_raw_sync` |
| Assume-valid | `getblockchaininfo` | `dogego_assumevalid`, `dogego_assumevalid_height`; CLI/config `-assumevalid` / `"assumevalid": "0"` to verify all scripts |
| Block data | `getblock`, `getblockheader`, `getrawtransaction` | Needs `rawblocks/`; tx index for confirmed txs |
| Filters | `getblockfilter`, `getblockfilterheader`, `scanblocks`, `reindexblockfilters` | BIP158 **basic**; `scanblocks` uses persisted filters |
| UTXO set | `gettxout`, `gettxoutsetinfo`, `scantxoutset`, `dumptxoutset`, `loadtxoutset` | Native in-memory UTXO cache + scans over `rawblocks/` (no Core `chainstate/`) |
| Control | `invalidateblock`, `reconsiderblock`, `verifychain`, `waitforblock*` | |

### Mempool & relay

| Workflow | Methods | DogeGo notes |
|----------|---------|--------------|
| Submit tx | `sendrawtransaction`, `testmempoolaccept` | Witness transactions require active P2MR rules and must satisfy the applicable relay policy. On mainnet, dust rejects match Core: `dust` (output below `-harddustlimit`) and `rate limited free transaction` (fee misses min relay + 0.01 DOGE per output below `-dustlimit`). Reboot testnet accepts non-standard txs, so the `dust` standardness reject is skipped there. The soft dust fee still applies. See [OPERATOR.md](OPERATOR.md) § Dust policy |
| Package | `submitpackage`, `createpstbcpfp` | As Dogecoin Core (`src/rpc/pstbpackage.cpp`, `src/wallet/pstbcpfp.cpp`). `submitpackage ["parent_hex","child_hex"] ( maxfeerate maxburnamount )` takes only a DIP-PSTB sweep and one child that spends its output 0; both enter the mempool or neither. Any other count is `package-not-pstb-pair` (no `package` key). The sweep may pay less than the min relay fee if the pair pays max(min relay fee for both sizes plus dust fees, mempool min fee for both sizes). `maxfeerate` is in DOGE/kB (default 0.10, 0 = no limit), `maxburnamount` in DOGE (default 0). Errors: not an array -8 `package must be an array of hex strings`, empty -8 `package is empty`, entry not a string -8 `package entry N is not a hex string`, bad hex or decode failure -22 `TX decode failed at index N`, bad amount -3. Result: `package_msg` (`success` or the reason), `accepted`, `package` (`parent_txid`, `child_txid`; fees, `package_size` and `package_feerate` only when both sizes are known; `required_fee` when computed), `tx-results` by wtxid (`txid`, `wtxid`, `vsize`, `fees.base` when the size is known, `already_known`, `error`), `replaced-transactions` (always empty). Reasons: `package-not-pstb-pair`, `package-topology`, `package-duplicate`, `package-too-large`, `package-fee-too-low`, `package-conflict`, `package-mempool-full`, `parent-invalid:<reason>`, `child-invalid:<reason>`, `missing-inputs`, `max-fee-exceeded`, `max-burn-exceeded`. `createpstbcpfp "sweep_hex" vout child_fee_koinu ( options )` signs the child (stateless key, no broadcast). Options: `fee_rate` (package rate in DOGE/kB; `child_fee_koinu` must be 0), `max_fee` (DOGE), `allow_high_fee` (bool); any other key is -8 `Unknown option: <key>`. Result: `hex`, `txid`, `parent_txid`, `package`, `child_fee_koinu`, `package_fee_koinu`, `package_vsize`, `package_koinu_per_kvb`, `parent_fee`, `child_fee`, `package_fee`, `package_size`, `package_feerate`, `required_fee`, `total_migration_cost`, `node_accepts`, `node_reason` (when not accepted), `submit`. Nodes relay the pair over normal P2P: no new message or service bit |
| Policy | `getmempoolinfo`, `getrawmempool`, `getmempoolentry`, `setmempoolpaused` | `dogego_*` policy fields on info. `bip125-replaceable` is true when the tx signals RBF or an unconfirmed ancestor does. Default `incrementalrelayfee` is 0.0001 DOGE/kB |
| Persist | `savemempool`, `loadmempool`, `importmempool` | JSON `dogego_mempool.json` only. The file stores arrival times. `loadmempool` returns `loaded`, `skipped`, and `expired`. `importmempool` stamps the current time |

### Mining & fees

| Workflow | Methods | DogeGo notes |
|----------|---------|--------------|
| Template | `getblocktemplate`, `submitblock`, `createauxblock`, `getauxblock` | AuxPoW era on mainnet. Packages below 0.01 DOGE/kB stay out, unless a child pays enough for the package. Coinbase fees are the fees the txs actually pay |
| Estimates | `estimatesmartfee`, `estimatefee`, `estimaterawfee` | Heuristic / confirm-stats - not full Core estimator |
| Local mine | `generate`, `generatetoaddress` | Reboot testnet and regtest local blocks. On regtest, AuxPoW starts at height 20 (`createauxblock`). |

### Raw transactions & PSBT

| Workflow | Methods | DogeGo notes |
|----------|---------|--------------|
| PQ commitments / carrier | `dogego_verifypqcommitment`, `dogego_createpqcarrier`, `dogego_sendpqcarrier`, `dogego_verifypqcarrier`, `createrawtransaction` (`pqcommit`) | BIP Phase-1: OP_RETURN + TX_C/TX_R. Verify uses authorized-input prevout (auto-resolve). See [PQ_CARRIER.md](PQ_CARRIER.md) |
| Build | `createrawtransaction`, `combinerawtransaction` | Legacy wire; no witness |
| Fund / sign | `fundrawtransaction`, `signrawtransaction`, `signrawtransactionwithkey`, `signrawtransactionwithwallet` | Wallet + UTXO cache |
| PSBT | `createpsbt`, `converttopsbt`, `decodepsbt`, `analyzepsbt`, `combinepsbt`, `joinpsbts`, `utxoupdatepsbt`, `finalizepsbt` | No BIP32 deriv paths in PSBT |
| Wallet PSBT | `walletcreatefundedpsbt`, `walletprocesspsbt`, `descriptorprocesspsbt`, `psbtbumpfee` | Built-in wallet only |

### Wallet (built-in)

See [WALLET.md](WALLET.md).

| Workflow | Methods | Notes |
|----------|---------|-------|
| Wallet 2FA (TOTP) | `walletpassphrase "pass" timeout "code"`, `dogego_walletotp "code"` | DogeGo-only. When 2FA is on, `walletpassphrase` needs the code as a 3rd argument (else **-13**). `dogego_walletotp` approves transactions above the 2FA amount, plus `dumpprivkey` / `dumpwallet`: one approval covers one call within the next 2 minutes. It returns `approved_until`, `send_threshold`, `recovery_codes_left`. Wrong code: **-14**; too many wrong codes: **-13**. See [WALLET.md](WALLET.md#two-factor-authentication-totp) |

### Network

| Workflow | Methods |
|----------|---------|
| Peers | `getpeerinfo`, `getconnectioncount`, `addnode`, `disconnectnode`, `setban`, `clearbanned`, `listbanned` |
| Addrman | `getnodeaddresses`, `getaddrmaninfo` |
| Info | `getnetworkinfo`, `getnettotals`, `getaddednodeinfo` |

**Integrator APIs (dashboard, loopback):** `GET /api/rpc/cookbook`, `GET /api/openrpc.json`, `GET /api/rpc/reference.html`, `GET /api/integration/guides`.

**DogeGo extensions:** `dogego_recoverheaders`, `dogego_verifypqcommitment` (OP_RETURN format), `dogego_createpqcarrier` / `dogego_sendpqcarrier` / `dogego_verifypqcarrier` (TX_C + TX_R; [PQ_CARRIER.md](PQ_CARRIER.md)).

## `dogego_*` fields

Many responses include extra keys explaining DogeGo behavior (storage model, sync state, policy). Do not rely on them in cross-node integrations.

## Contributing examples

Add a subsection under the right workflow with:

```bash
curl -s --user 'USER:PASS' -H 'content-type: application/json' \
  -d '{"jsonrpc":"1.0","id":1,"method":"METHOD","params":[...]}' \
  http://127.0.0.1:22555/
```

Then mirror a short summary in `ui/docs_index.go` for the **Docs** tab.
