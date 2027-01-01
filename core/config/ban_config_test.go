// SPDX-License-Identifier: MIT

package config

import "testing"

// Core -banscore / -bantime defaults (DEFAULT_BANSCORE_THRESHOLD 100,
// DEFAULT_MISBEHAVING_BANTIME 86400) and the config file values.
func TestEffectiveBanScoreAndTime(t *testing.T) {
	var m Merged
	if m.EffectiveBanScore() != 100 || m.EffectiveBanTime() != 86400 {
		t.Fatalf("defaults %d %d", m.EffectiveBanScore(), m.EffectiveBanTime())
	}
	score, ban := 50, int64(600)
	m.BanScore, m.BanTime = &score, &ban
	if m.EffectiveBanScore() != 50 || m.EffectiveBanTime() != 600 {
		t.Fatalf("set %d %d", m.EffectiveBanScore(), m.EffectiveBanTime())
	}
}
