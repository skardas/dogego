// SPDX-License-Identifier: MIT

package shrincs

import "testing"

func benchVerify(b *testing.B, key string, idx int) {
	pk, m, sig := fixture(b, key, idx)
	b.SetBytes(int64(len(sig)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !Verify(pk, sig, m) {
			b.Fatal("rejected")
		}
	}
}

func BenchmarkVerifyStatefulDepth1(b *testing.B)   { benchVerify(b, "unbalanced8", 0) }
func BenchmarkVerifyStatefulDepth8(b *testing.B)   { benchVerify(b, "unbalanced8", 2) }
func BenchmarkVerifyStatefulDepth255(b *testing.B) { benchVerify(b, "unbalanced255", 0) }
func BenchmarkVerifyStateless(b *testing.B)        { benchVerify(b, "unbalanced8", 4) }

func BenchmarkSignStateful(b *testing.B) {
	_, sk := testKey(b, Structure{Unbalanced, 8})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sk.signStatefulUnchecked([]byte(SegwitP2MRContext), [32]byte{byte(i)}, 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkSignStateless(b *testing.B) {
	_, sk := testKey(b, Structure{Unbalanced, 8})
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sk.SignStateless([32]byte{byte(i)}, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGenerateKey(b *testing.B) {
	seed := make([]byte, 48)
	for i := 0; i < b.N; i++ {
		seed[0] = byte(i)
		if _, _, err := GenerateKey(seed); err != nil {
			b.Fatal(err)
		}
	}
}
