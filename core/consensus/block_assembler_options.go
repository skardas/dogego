// Copyright (c) 2026 Paulo Vidal (https://x.com/inevitable360, https://github.com/qlpqlp)
//
// SPDX-License-Identifier: MIT
// See LICENSE for copyright attribution to upstream Bitcoin/Dogecoin Core.

package consensus

import "sync"

// MaxBlockSerializedSize is Core MAX_BLOCK_SERIALIZED_SIZE.
const MaxBlockSerializedSize = 4_000_000

// BlockAssemblerLimits are the template limits of Core BlockAssembler.
type BlockAssemblerLimits struct {
	MaxWeight    int
	MaxSize      int
	PrioritySize int
	// SizeAccounting is Core fNeedSizeAccounting: serialized size is
	// counted when MaxSize is below the consensus maximum.
	SizeAccounting bool
}

var (
	assemblerMu        sync.RWMutex
	assemblerWeightSet bool
	assemblerWeight    = DefaultBlockMaxWeight
	assemblerSizeSet   bool
	assemblerSize      = DefaultBlockMaxSize
	assemblerPriority  = DefaultBlockPrioritySize
)

// SetBlockAssemblerOptions sets -blockmaxweight, -blockmaxsize and
// -blockprioritysize. weight or size 0 means the option is not set.
// priority < 0 keeps the default.
func SetBlockAssemblerOptions(weight, size, priority int) {
	assemblerMu.Lock()
	defer assemblerMu.Unlock()
	assemblerWeightSet, assemblerWeight = weight > 0, weight
	if weight <= 0 {
		assemblerWeight = DefaultBlockMaxWeight
	}
	assemblerSizeSet, assemblerSize = size > 0, size
	if size <= 0 {
		assemblerSize = DefaultBlockMaxSize
	}
	if priority >= 0 {
		assemblerPriority = priority
	} else {
		assemblerPriority = DefaultBlockPrioritySize
	}
}

// CurrentBlockAssemblerLimits is the Core BlockAssembler constructor: with
// neither option, the defaults (3,000,000 weight, 750,000 bytes); with only
// -blockmaxweight, no size limit beyond consensus; with only -blockmaxsize,
// weight = 4 * size. Weight stays in [4000, MAX_BLOCK_WEIGHT-4000] and size
// in [1000, MAX_BLOCK_SERIALIZED_SIZE-1000]. The priority area is at most
// the size limit.
func CurrentBlockAssemblerLimits() BlockAssemblerLimits {
	return blockAssemblerLimitsWith(0)
}

// blockAssemblerLimitsWith is CurrentBlockAssemblerLimits with
// -blockmaxweight=weight when weight > 0 (a caller's explicit limit).
func blockAssemblerLimitsWith(weightArg int) BlockAssemblerLimits {
	assemblerMu.RLock()
	defer assemblerMu.RUnlock()
	weightSet, weightOpt := assemblerWeightSet, assemblerWeight
	if weightArg > 0 {
		weightSet, weightOpt = true, weightArg
	}
	weight, size := DefaultBlockMaxWeight, DefaultBlockMaxSize
	if weightSet {
		weight = weightOpt
		size = MaxBlockSerializedSize
	}
	if assemblerSizeSet {
		size = assemblerSize
		if !weightSet {
			weight = size * WitnessScaleFactor
		}
	}
	weight = max(4000, min(MaxBlockWeight-4000, weight))
	size = max(1000, min(MaxBlockSerializedSize-1000, size))
	return BlockAssemblerLimits{
		MaxWeight:      weight,
		MaxSize:        size,
		PrioritySize:   min(size, assemblerPriority),
		SizeAccounting: size < MaxBlockSerializedSize-1000,
	}
}

// CorePolicyOptions are the Core relay and block assembler options of the
// node config. A nil pointer or a zero int keeps Core's default.
type CorePolicyOptions struct {
	BlockMaxWeight     int
	BlockMaxSize       int
	BlockPrioritySize  *int
	BlockMinTxFee      *uint64
	MempoolReplacement *bool
	BytesPerSigOp      *int
	LimitFreeRelay     *int
	RelayPriority      *bool
}

// ApplyCorePolicyOptions installs the options for this process.
func ApplyCorePolicyOptions(o CorePolicyOptions) {
	priority := -1
	if o.BlockPrioritySize != nil {
		priority = max(0, *o.BlockPrioritySize)
	}
	SetBlockAssemblerOptions(o.BlockMaxWeight, o.BlockMaxSize, priority)
	if o.BlockMinTxFee != nil {
		SetBlockMinTxFeePerKB(*o.BlockMinTxFee)
	}
	if o.MempoolReplacement != nil {
		SetMempoolReplacement(*o.MempoolReplacement)
	}
	if o.BytesPerSigOp != nil {
		SetBytesPerSigOp(int64(*o.BytesPerSigOp))
	}
	if o.LimitFreeRelay != nil {
		SetLimitFreeRelay(int64(*o.LimitFreeRelay))
	}
	if o.RelayPriority != nil {
		SetRelayPriority(*o.RelayPriority)
	}
}
