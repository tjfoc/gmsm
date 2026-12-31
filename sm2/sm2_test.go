/*
Copyright Suzhou Tongji Fintech Research Institute 2017 All Rights Reserved.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

                 http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package sm2

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io/ioutil"
	"math/big"
	"os"
	"testing"
)

func TestSm2(t *testing.T) {
	priv, err := GenerateKey(rand.Reader) // 生成密钥对
	fmt.Println(priv)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("%v\n", priv.Curve.IsOnCurve(priv.X, priv.Y)) // 验证是否为sm2的曲线
	pub := &priv.PublicKey
	msg := []byte("123456")
	d0, err := pub.EncryptAsn1(msg, rand.Reader)
	if err != nil {
		fmt.Printf("Error: failed to encrypt %s: %v\n", msg, err)
		return
	}
	// fmt.Printf("Cipher text = %v\n", d0)
	d1, err := priv.DecryptAsn1(d0)
	if err != nil {
		fmt.Printf("Error: failed to decrypt: %v\n", err)
	}
	fmt.Printf("clear text = %s\n", d1)
	d2, err := Encrypt(pub, msg, rand.Reader, C1C2C3)
	if err != nil {
		fmt.Printf("Error: failed to encrypt %s: %v\n", msg, err)
		return
	}
	// fmt.Printf("Cipher text = %v\n", d0)
	d3, err := Decrypt(priv, d2, C1C2C3)
	if err != nil {
		fmt.Printf("Error: failed to decrypt: %v\n", err)
	}
	fmt.Printf("clear text = %s\n", d3)
	msg, _ = ioutil.ReadFile("ifile")             // 从文件读取数据
	sign, err := priv.Sign(rand.Reader, msg, nil) // 签名
	if err != nil {
		t.Fatal(err)
	}

	err = ioutil.WriteFile("TestResult", sign, os.FileMode(0644))
	if err != nil {
		t.Fatal(err)
	}
	signdata, _ := ioutil.ReadFile("TestResult")
	ok := priv.PublicKey.Verify(msg, signdata) // 密钥验证
	if ok != true {
		fmt.Printf("Verify error\n")
	} else {
		fmt.Printf("Verify ok\n")
	}
	pubKey := priv.PublicKey
	ok = pubKey.Verify(msg, signdata) // 公钥验证
	if ok != true {
		fmt.Printf("Verify error\n")
	} else {
		fmt.Printf("Verify ok\n")
	}

}

func BenchmarkSM2(t *testing.B) {
	t.ReportAllocs()
	msg := []byte("test")
	priv, err := GenerateKey(nil) // 生成密钥对
	if err != nil {
		t.Fatal(err)
	}
	t.ResetTimer()
	for i := 0; i < t.N; i++ {
		sign, err := priv.Sign(nil, msg, nil) // 签名
		if err != nil {
			t.Fatal(err)
		}
		priv.PublicKey.Verify(msg, sign) // 密钥验证
	}
}

func TestKEB2(t *testing.T) {
	ida := []byte{'1', '2', '3', '4', '5', '6', '7', '8',
		'1', '2', '3', '4', '5', '6', '7', '8'}
	idb := []byte{'1', '2', '3', '4', '5', '6', '7', '8',
		'1', '2', '3', '4', '5', '6', '7', '8'}
	daBuf := []byte{0x81, 0xEB, 0x26, 0xE9, 0x41, 0xBB, 0x5A, 0xF1,
		0x6D, 0xF1, 0x16, 0x49, 0x5F, 0x90, 0x69, 0x52,
		0x72, 0xAE, 0x2C, 0xD6, 0x3D, 0x6C, 0x4A, 0xE1,
		0x67, 0x84, 0x18, 0xBE, 0x48, 0x23, 0x00, 0x29}
	dbBuf := []byte{0x78, 0x51, 0x29, 0x91, 0x7D, 0x45, 0xA9, 0xEA,
		0x54, 0x37, 0xA5, 0x93, 0x56, 0xB8, 0x23, 0x38,
		0xEA, 0xAD, 0xDA, 0x6C, 0xEB, 0x19, 0x90, 0x88,
		0xF1, 0x4A, 0xE1, 0x0D, 0xEF, 0xA2, 0x29, 0xB5}
	raBuf := []byte{0xD4, 0xDE, 0x15, 0x47, 0x4D, 0xB7, 0x4D, 0x06,
		0x49, 0x1C, 0x44, 0x0D, 0x30, 0x5E, 0x01, 0x24,
		0x00, 0x99, 0x0F, 0x3E, 0x39, 0x0C, 0x7E, 0x87,
		0x15, 0x3C, 0x12, 0xDB, 0x2E, 0xA6, 0x0B, 0xB3}

	rbBuf := []byte{0x7E, 0x07, 0x12, 0x48, 0x14, 0xB3, 0x09, 0x48,
		0x91, 0x25, 0xEA, 0xED, 0x10, 0x11, 0x13, 0x16,
		0x4E, 0xBF, 0x0F, 0x34, 0x58, 0xC5, 0xBD, 0x88,
		0x33, 0x5C, 0x1F, 0x9D, 0x59, 0x62, 0x43, 0xD6}

	expk := []byte{0x6C, 0x89, 0x34, 0x73, 0x54, 0xDE, 0x24, 0x84,
		0xC6, 0x0B, 0x4A, 0xB1, 0xFD, 0xE4, 0xC6, 0xE5}

	curve := P256Sm2()
	curve.ScalarBaseMult(daBuf)
	da := new(PrivateKey)
	da.PublicKey.Curve = curve
	da.D = new(big.Int).SetBytes(daBuf)
	da.PublicKey.X, da.PublicKey.Y = curve.ScalarBaseMult(daBuf)

	db := new(PrivateKey)
	db.PublicKey.Curve = curve
	db.D = new(big.Int).SetBytes(dbBuf)
	db.PublicKey.X, db.PublicKey.Y = curve.ScalarBaseMult(dbBuf)

	ra := new(PrivateKey)
	ra.PublicKey.Curve = curve
	ra.D = new(big.Int).SetBytes(raBuf)
	ra.PublicKey.X, ra.PublicKey.Y = curve.ScalarBaseMult(raBuf)

	rb := new(PrivateKey)
	rb.PublicKey.Curve = curve
	rb.D = new(big.Int).SetBytes(rbBuf)
	rb.PublicKey.X, rb.PublicKey.Y = curve.ScalarBaseMult(rbBuf)

	k1, Sb, S2, err := KeyExchangeB(16, ida, idb, db, &da.PublicKey, rb, &ra.PublicKey)
	if err != nil {
		t.Error(err)
	}
	k2, S1, Sa, err := KeyExchangeA(16, ida, idb, da, &db.PublicKey, ra, &rb.PublicKey)
	if err != nil {
		t.Error(err)
	}
	if bytes.Compare(k1, k2) != 0 {
		t.Error("key exchange differ")
	}
	if bytes.Compare(k1, expk) != 0 {
		t.Errorf("expected %x, found %x", expk, k1)
	}
	if bytes.Compare(S1, Sb) != 0 {
		t.Error("hash verfication failed")
	}
	if bytes.Compare(Sa, S2) != 0 {
		t.Error("hash verfication failed")
	}
}

// 横坐标很小的曲线点 (x, y)。x + p 小于 2^256，按模 p 仍满足曲线方程，但坐标不在 [0, p) 内
func smallXPoint(t *testing.T) (x, y *big.Int) {
	params := P256Sm2().Params()
	for i := int64(1); i < 1000; i++ {
		x = big.NewInt(i)
		// y^2 = x^3 - 3x + b
		y2 := new(big.Int).Exp(x, big.NewInt(3), params.P)
		y2.Sub(y2, new(big.Int).Mul(x, big.NewInt(3)))
		y2.Add(y2, params.B)
		y2.Mod(y2, params.P)
		if y = new(big.Int).ModSqrt(y2, params.P); y != nil {
			return x, y
		}
	}
	t.Fatal("no small x on the curve")
	return nil, nil
}

// 不知道私钥时构造摘要级 Verify 接受的 (e, r, s)：R = [u]G + [v]Q，s = u，r = v - u，e = r - x_R
func digestSignature(pub *PublicKey) (e []byte, r, s *big.Int) {
	c := pub.Curve
	n := c.Params().N
	u, v := big.NewInt(5), big.NewInt(7)
	x1, y1 := c.ScalarBaseMult(u.Bytes())
	x2, y2 := c.ScalarMult(pub.X, pub.Y, v.Bytes())
	xr, _ := c.Add(x1, y1, x2, y2)
	r = new(big.Int).Sub(v, u)
	ev := new(big.Int).Sub(r, xr)
	ev.Mod(ev, n)
	b := ev.Bytes()
	return append(make([]byte, 32-len(b)), b...), r, u
}

func TestSm2VerifyInvalidPublicKey(t *testing.T) {
	c := P256Sm2()
	params := c.Params()
	msg := []byte("message")
	one := big.NewInt(1)

	// 公钥 (0, 0)：取 s = 1、r = (e + x_G) mod n，不需要私钥
	zero := &PublicKey{Curve: c, X: new(big.Int), Y: new(big.Int)}
	digest, err := zero.Sm3Digest(msg, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := new(big.Int).SetBytes(digest)
	r.Add(r, params.Gx)
	r.Mod(r, params.N)
	sig, _ := SignDigitToSignData(r, one)
	if Sm2Verify(zero, msg, nil, r, one) || zero.Verify(msg, sig) {
		t.Error("forged signature under public key (0, 0) accepted")
	}
	if Verify(zero, nil, new(big.Int).Mod(params.Gx, params.N), one) {
		t.Error("forged digest signature under public key (0, 0) accepted")
	}

	// 有效公钥 Q 和摘要级签名，坐标换成 x + p 后应拒绝
	x, y := smallXPoint(t)
	q := &PublicKey{Curve: c, X: x, Y: y}
	e, r, s := digestSignature(q)
	if !Verify(q, e, r, s) {
		t.Fatal("digest signature under a valid public key rejected")
	}
	if Verify(&PublicKey{Curve: c, X: new(big.Int).Add(x, params.P), Y: y}, e, r, s) {
		t.Error("public key with x >= p accepted")
	}

	// 其他无效公钥：不 panic，返回 false
	priv, err := GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r, s, err = Sm2Sign(priv, msg, nil, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ = priv.PublicKey.Sm3Digest(msg, nil)
	sig, _ = SignDigitToSignData(r, s)
	if !Sm2Verify(&priv.PublicKey, msg, nil, r, s) || !Verify(&priv.PublicKey, digest, r, s) ||
		!priv.PublicKey.Verify(msg, sig) {
		t.Fatal("valid signature rejected")
	}
	for _, tc := range []struct {
		name string
		pub  *PublicKey
	}{
		{"nil coordinates", &PublicKey{Curve: c}},
		{"nil y", &PublicKey{Curve: c, X: priv.X}},
		{"not on curve", &PublicKey{Curve: c, X: priv.X, Y: new(big.Int).Add(priv.Y, one)}},
		{"negative x", &PublicKey{Curve: c, X: new(big.Int).Sub(priv.X, params.P), Y: priv.Y}},
		{"y >= p", &PublicKey{Curve: c, X: priv.X, Y: new(big.Int).Add(priv.Y, params.P)}},
	} {
		if Sm2Verify(tc.pub, msg, nil, r, s) || Verify(tc.pub, digest, r, s) || tc.pub.Verify(msg, sig) {
			t.Errorf("%s: invalid public key accepted", tc.name)
		}
	}
}
