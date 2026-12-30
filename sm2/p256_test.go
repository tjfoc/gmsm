package sm2

import (
	"math/big"
	"testing"
)

func TestSM2P256AddSamePoint(t *testing.T) {
	c := P256Sm2()
	params := c.Params()
	x, y := c.Add(params.Gx, params.Gy, params.Gx, params.Gy)
	wantX, wantY := c.Double(params.Gx, params.Gy)
	if x.Cmp(wantX) != 0 || y.Cmp(wantY) != 0 {
		t.Errorf("Add(G, G) = (%x, %x), want (%x, %x)", x, y, wantX, wantY)
	}
}

func TestSM2P256ScalarMultSamePoint(t *testing.T) {
	c := P256Sm2()
	params := c.Params()
	// The last wNAF step of n - 6 subtracts a point equal to the accumulator.
	k := new(big.Int).Sub(params.N, big.NewInt(6)).Bytes()
	x, y := c.ScalarMult(params.Gx, params.Gy, k)
	wantX, wantY := c.ScalarBaseMult(k)
	if x.Cmp(wantX) != 0 || y.Cmp(wantY) != 0 {
		t.Errorf("ScalarMult(G, n-6) = (%x, %x), want (%x, %x)", x, y, wantX, wantY)
	}
}
