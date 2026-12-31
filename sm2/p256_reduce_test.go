package sm2

import (
	"math/big"
	"testing"
)

func TestSM2P256ReduceDegreeBorrow(t *testing.T) {
	P256Sm2()
	// These are raw Montgomery limbs. Each case reaches x == 1 with
	// tmp[i+9] == 0, so an unnecessary borrow would wrap that limb.
	for _, tc := range []struct {
		name string
		a, b sm2P256FieldElement
	}{
		{
			name: "with incoming borrow",
			a:    sm2P256FieldElement{1},
			b:    sm2P256FieldElement{1, 1},
		},
		{
			name: "without incoming borrow",
			a:    sm2P256FieldElement{0: 1, 4: 1 << 28},
			b:    sm2P256FieldElement{0: bottom29Bits, 2: 129, 4: 1 << 28},
		},
		{
			name: "square",
			a:    sm2P256FieldElement{0: 1, 6: 1},
			b:    sm2P256FieldElement{0: 1, 6: 1},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := new(big.Int).Mul(sm2P256ToBig(&tc.a), sm2P256ToBig(&tc.b))
			want.Mod(want, sm2P256.P)

			var product sm2P256FieldElement
			sm2P256Mul(&product, &tc.a, &tc.b)
			if got := sm2P256ToBig(&product); got.Cmp(want) != 0 {
				t.Errorf("sm2P256Mul = %x, want %x", got, want)
			}
			if tc.a == tc.b {
				var square sm2P256FieldElement
				sm2P256Square(&square, &tc.a)
				if got := sm2P256ToBig(&square); got.Cmp(want) != 0 {
					t.Errorf("sm2P256Square = %x, want %x", got, want)
				}
			}
		})
	}
}
