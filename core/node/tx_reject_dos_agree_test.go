// SPDX-License-Identifier: MIT

package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"dogego/consensus"
	"dogego/wire"
)

// consensusRejectCodes maps the consensus RejectCode* names to their values.
var consensusRejectCodes = map[string]int{
	"RejectCodeInvalid":         consensus.RejectCodeInvalid,
	"RejectCodeNonstandard":     consensus.RejectCodeNonstandard,
	"RejectCodeInsufficientFee": consensus.RejectCodeInsufficientFee,
	"RejectCodeDuplicate":       consensus.RejectCodeDuplicate,
	"RejectCodeHighFee":         consensus.RejectCodeHighFee,
	"RejectCodeAlreadyKnown":    consensus.RejectCodeAlreadyKnown,
	"RejectCodeConflict":        consensus.RejectCodeConflict,
}

// TestTxRejectDoSMatchesConsensus checks that the node's Core table
// (coreTxRejectTable, coreTxRejectFor) and the DoS values consensus attaches
// to its admission errors agree for every reason string:
//   - every literal reason of a consensus reject(code, dos, "reason", ...)
//     call in the consensus sources;
//   - every reason of the node table, as consensus reports it for an error
//     that carries no MempoolReject (consensus.MempoolRejectDoS/Code);
//   - every reason consensus derives from its sentinel errors.
//
// Peers are scored with these values (classifyTxReject), so a mismatch
// would punish a peer differently from Core.
func TestTxRejectDoSMatchesConsensus(t *testing.T) {
	checked := map[string]bool{}
	check := func(src, reason string, code, dos int) {
		t.Helper()
		checked[reason] = true
		want := coreTxRejectFor(reason)
		if want.dos != dos {
			t.Errorf("%s: %q: consensus DoS %d, node table DoS %d", src, reason, dos, want.dos)
		}
		if want.code != code {
			t.Errorf("%s: %q: consensus code %#x, node table code %#x", src, reason, code, want.code)
		}
		st := classifyTxReject(&consensus.MempoolReject{Reason: reason, Code: code, DoS: dos}, nil)
		if st.dos != dos {
			t.Errorf("%s: %q: classifyTxReject DoS %d, consensus DoS %d", src, reason, st.dos, dos)
		}
	}

	// 1. Literal reasons of consensus reject(...) calls.
	files, err := filepath.Glob(filepath.Join("..", "consensus", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("consensus sources: %v", err)
	}
	re := regexp.MustCompile(`reject\((RejectCode\w+), (\d+), "([^"]+)"`)
	literals := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			code, ok := consensusRejectCodes[m[1]]
			if !ok {
				t.Fatalf("%s: unknown reject code %s", f, m[1])
			}
			dos, _ := strconv.Atoi(m[2])
			reason := m[3]
			// Reasons built as prefix + "(" + detail + ")".
			if strings.HasSuffix(reason, " (") || strings.HasSuffix(reason, "(") {
				reason = strings.TrimSpace(strings.TrimSuffix(reason, "(")) + " (detail)"
			}
			check(filepath.Base(f)+" reject()", reason, code, dos)
			literals++
		}
	}
	if literals < 25 {
		t.Fatalf("found only %d reject() calls in consensus; the pattern no longer matches", literals)
	}

	// 2. Every node table reason through consensus's fallback for plain
	// errors (the way CheckTransaction and CheckTxInputs report).
	reasons := make([]string, 0, len(coreTxRejectTable))
	for r := range coreTxRejectTable {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		var e error = errors.New(r)
		if consensus.MempoolRejectReason(e) != r {
			// IsStandardTx reasons come wrapped in ErrNonStandardTx.
			e = fmt.Errorf("%w: %s", consensus.ErrNonStandardTx, r)
		}
		if got := consensus.MempoolRejectReason(e); got != r {
			// Only made by an explicit reject() call (covered in step 1)
			// or by a sentinel (step 3).
			continue
		}
		check("MempoolRejectDoS fallback", r, consensus.MempoolRejectCode(e), consensus.MempoolRejectDoS(e))
	}

	// 3. Sentinel errors.
	sentinels := []error{
		consensus.ErrInsufficientPriority, consensus.ErrRateLimitedFree, consensus.ErrMempoolCoinbase,
		consensus.ErrSoftDustFee, consensus.ErrMinRelayFee, consensus.ErrAbsurdlyHighFee, consensus.ErrNonFinalTx,
		consensus.ErrSequenceLock, consensus.ErrCoinbaseImmature, consensus.ErrWitnessNotSupported,
		consensus.ErrTxSigops, consensus.ErrRBFInsufficientFee, consensus.ErrRBFNotReplaceable,
		consensus.ErrRBFTxTooManyDescendants, consensus.ErrNonStandardWitness, consensus.ErrRBFTooManyConflicts,
		consensus.ErrRBFNewUnconfirmedInput, consensus.ErrTxInMempool, consensus.ErrSpendsConflictingTx,
		consensus.ErrSpendInMempool, consensus.ErrSpendOnChain, consensus.ErrTxAlreadyInBlock,
	}
	for _, e := range sentinels {
		r := consensus.MempoolRejectReason(e)
		check("sentinel "+e.Error(), r, consensus.MempoolRejectCode(e), consensus.MempoolRejectDoS(e))
	}

	t.Logf("%d reject() literals, %d distinct reasons compared", literals, len(checked))
	// Every node table reason with a DoS above 0 must have been compared.
	for _, r := range reasons {
		if coreTxRejectTable[r].dos > 0 && !checked[r] {
			t.Errorf("node table reason %q (DoS %d) is not produced by consensus", r, coreTxRejectTable[r].dos)
		}
	}
	for _, r := range []string{"mandatory-script-verify-flag-failed (detail)", "non-mandatory-script-verify-flag (detail)", "bad-dip-spend"} {
		if !checked[r] {
			t.Errorf("reason %q was not compared", r)
		}
	}
	if coreTxRejectFor("bad-dip-spend").dos != 0 || coreTxRejectFor("non-mandatory-script-verify-flag (x)").dos != 0 ||
		coreTxRejectFor("insufficient priority").dos != 0 || coreTxRejectFor("mempool min fee not met").dos != 0 ||
		coreTxRejectFor("dust").code != wire.RejectNonstandard {
		t.Fatal("Core DoS 0 reasons must score 0")
	}
}
