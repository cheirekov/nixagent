package bip340

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestVectors(t *testing.T) {
	// BIP-0340 test-vectors.csv, signing cases 0 and 1.
	vectors := []struct{ secret, pub, aux, msg, sig string }{
		{strings.Repeat("0", 63) + "3", "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9", strings.Repeat("0", 64), strings.Repeat("0", 64), "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"},
		{"B7E151628AED2A6ABF7158809CF4F3C762E7160F38B4DA56A784D9045190CFEF", "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659", strings.Repeat("0", 63) + "1", "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89", "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A"},
	}
	decode := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	for i, v := range vectors {
		k, err := New(decode(v.secret))
		if err != nil {
			t.Fatal(err)
		}
		msg := decode(v.msg)
		sig, err := k.sign(msg, decode(v.aux))
		if err != nil || !strings.EqualFold(hex.EncodeToString(k.Public()), v.pub) || !strings.EqualFold(hex.EncodeToString(sig), v.sig) {
			t.Fatalf("%d: %X %X %v", i, k.Public(), sig, err)
		}
		sig[1] ^= 1
		if k.verify(msg, sig) {
			t.Fatal("приет е грешен подпис")
		}
	}
}
