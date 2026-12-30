package sm2

import (
	"math/big"
	"testing"
)

func TestSM2P256ScalarBaseMultLongScalar(t *testing.T) {
	c := P256Sm2()
	params := c.Params()
	k := big.NewInt(12345)
	wantX, wantY := c.ScalarBaseMult(k.Bytes())
	// 长于 32 字节的标量，值小于 n 和不小于 n 两种
	for _, tc := range []struct {
		name   string
		scalar []byte
	}{
		{"leading zeros", append(make([]byte, 33), k.Bytes()...)},
		{"at least n", append(make([]byte, 8), new(big.Int).Add(params.N, k).Bytes()...)},
	} {
		x, y := c.ScalarBaseMult(tc.scalar)
		if x.Cmp(wantX) != 0 || y.Cmp(wantY) != 0 {
			t.Errorf("%s: ScalarBaseMult = (%x, %x), want (%x, %x)", tc.name, x, y, wantX, wantY)
		}
	}
	if x, y := c.ScalarBaseMult(make([]byte, 33)); x.Sign() != 0 || y.Sign() != 0 {
		t.Errorf("ScalarBaseMult(33 zero bytes) = (%x, %x), want (0, 0)", x, y)
	}
}
