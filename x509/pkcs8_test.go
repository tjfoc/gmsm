package x509

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"math/big"
	"strings"
	"testing"

	"github.com/tjfoc/gmsm/sm2"
)

// d 和 [d]G 组成的密钥
func keyFromD(d *big.Int) *sm2.PrivateKey {
	c := sm2.P256Sm2()
	priv := &sm2.PrivateKey{D: d}
	priv.Curve = c
	priv.X, priv.Y = c.ScalarBaseMult(new(big.Int).Mod(d, c.Params().N).Bytes())
	return priv
}

func TestPrivateKeyImportRange(t *testing.T) {
	n := sm2.P256Sm2().Params().N
	scalarBytes := func(d *big.Int) []byte {
		b := d.Bytes()
		return append(make([]byte, 32-len(b)), b...)
	}
	ecDER := func(d *big.Int) []byte {
		der, err := asn1.Marshal(sm2PrivateKey{Version: 1, PrivateKey: scalarBytes(d),
			NamedCurveOID: oidNamedCurveP256SM2})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	pkcs8DER := func(d *big.Int) []byte {
		var algo pkix.AlgorithmIdentifier
		algo.Algorithm = oidSM2
		algo.Parameters.FullBytes = []byte{6, 8, 42, 129, 28, 207, 85, 1, 130, 45}
		der, err := asn1.Marshal(pkcs8{Version: 0, Algo: algo, PrivateKey: ecDER(d)})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, d := range []*big.Int{big.NewInt(0), new(big.Int).Sub(n, big.NewInt(1))} {
		if _, err := ParseSm2PrivateKey(ecDER(d)); err == nil {
			t.Errorf("ParseSm2PrivateKey accepted d = %x", d)
		}
		if _, err := ParsePKCS8UnecryptedPrivateKey(pkcs8DER(d)); err == nil {
			t.Errorf("ParsePKCS8UnecryptedPrivateKey accepted d = %x", d)
		}
		if _, err := ReadPrivateKeyFromHex(hex.EncodeToString(d.Bytes())); err == nil {
			t.Errorf("ReadPrivateKeyFromHex accepted d = %x", d)
		}
	}
	// 私钥字段为空
	if _, err := ParseSm2PrivateKey([]byte{0x30, 0x05, 0x02, 0x01, 0x00, 0x04, 0x00}); err == nil {
		t.Error("ParseSm2PrivateKey accepted an empty private key")
	}
	for _, s := range []string{"", "00", strings.Repeat("0", 64)} {
		if _, err := ReadPrivateKeyFromHex(s); err == nil {
			t.Errorf("ReadPrivateKeyFromHex(%q) accepted d = 0", s)
		}
	}
	for _, d := range []*big.Int{big.NewInt(1), new(big.Int).Sub(n, big.NewInt(2))} {
		want := keyFromD(d)
		check := func(name string, got *sm2.PrivateKey, err error) {
			if err != nil || got.D.Cmp(want.D) != 0 || got.X.Cmp(want.X) != 0 || got.Y.Cmp(want.Y) != 0 {
				t.Errorf("%s with d = %x: %v, %v", name, d, got, err)
			}
		}
		got, err := ParseSm2PrivateKey(ecDER(d))
		check("ParseSm2PrivateKey", got, err)
		got, err = ParsePKCS8UnecryptedPrivateKey(pkcs8DER(d))
		check("ParsePKCS8UnecryptedPrivateKey", got, err)
		got, err = ReadPrivateKeyFromHex(hex.EncodeToString(scalarBytes(d)))
		check("ReadPrivateKeyFromHex", got, err)
	}
}
