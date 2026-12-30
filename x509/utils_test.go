package x509

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/tjfoc/gmsm/sm2"
)

func TestPrivateKeyHexRoundTrip(t *testing.T) {
	check := func(key *sm2.PrivateKey) string {
		t.Helper()
		s := WritePrivateKeyToHex(key)
		got, err := ReadPrivateKeyFromHex(s)
		if err != nil || got == nil || got.D.Cmp(key.D) != 0 || got.X.Cmp(key.X) != 0 || got.Y.Cmp(key.Y) != 0 {
			t.Errorf("d = %x: ReadPrivateKeyFromHex(%q) = %v, %v", key.D, s, got, err)
		}
		return s
	}
	c := sm2.P256Sm2()
	for _, d := range []*big.Int{
		big.NewInt(1), big.NewInt(0x10), big.NewInt(0x100),
		new(big.Int).Lsh(big.NewInt(1), 252), new(big.Int).Sub(c.Params().N, big.NewInt(2)),
	} {
		key := &sm2.PrivateKey{D: d}
		key.Curve = c
		key.X, key.Y = c.ScalarBaseMult(d.Bytes())
		if s := check(key); d.Cmp(big.NewInt(0x100)) == 0 && s != "0100" {
			t.Errorf("WritePrivateKeyToHex(0x100) = %q, want \"0100\"", s)
		}
	}
	for i := 0; i < 64; i++ {
		key, err := sm2.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		check(key)
	}
}
