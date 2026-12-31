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

package sm3

import (
	"bytes"
	"fmt"
	"io/ioutil"
	"os"
	"testing"
)

func byteToString(b []byte) string {
	ret := ""
	for i := 0; i < len(b); i++ {
		ret += fmt.Sprintf("%02x", b[i])
	}
	fmt.Println("ret = ", ret)
	return ret
}
func TestSm3(t *testing.T) {
	msg := []byte("test")
	err := ioutil.WriteFile("ifile", msg, os.FileMode(0644)) // 生成测试文件
	if err != nil {
		t.Fatal(err)
	}
	msg, err = ioutil.ReadFile("ifile")
	if err != nil {
		t.Fatal(err)
	}
	hw := New()
	hw.Write(msg)
	hash := hw.Sum(nil)
	fmt.Println(hash)
	fmt.Printf("hash = %d\n", len(hash))
	fmt.Printf("%s\n", byteToString(hash))
	hash1 := Sm3Sum(msg)
	fmt.Println(hash1)
	fmt.Printf("%s\n", byteToString(hash1))

}

func BenchmarkSm3(t *testing.B) {
	t.ReportAllocs()
	msg := []byte("test")
	hw := New()
	for i := 0; i < t.N; i++ {

		hw.Sum(nil)
		Sm3Sum(msg)
	}
}

func TestSm3SumAppends(t *testing.T) {
	msg := []byte("abc")
	want := Sm3Sum(msg)
	h := New()
	h.Write(msg)

	// 剩余容量不足 32 字节时新建数组，b 不变
	b := []byte("prefix")
	if got := h.Sum(b); !bytes.Equal(got, append([]byte("prefix"), want...)) {
		t.Errorf("Sum(%q) = %x, want prefix followed by %x", b, got, want)
	}
	if string(b) != "prefix" {
		t.Errorf("Sum changed its argument to %q", b)
	}

	// 剩余容量足够时追加在 b 的可见字节之后
	buf := make([]byte, 6, 64)
	copy(buf, "prefix")
	got := h.Sum(buf)
	if !bytes.Equal(got, append([]byte("prefix"), want...)) || &got[0] != &buf[0] {
		t.Errorf("Sum(buf) = %x, want prefix followed by %x in place", got, want)
	}

	// 状态不变，可以重复调用，也可以继续写入
	if got := h.Sum(nil); !bytes.Equal(got, want) {
		t.Errorf("Sum(nil) after Sum(b) = %x, want %x", got, want)
	}
	h.Write([]byte("def"))
	if got, want := h.Sum(nil), Sm3Sum([]byte("abcdef")); !bytes.Equal(got, want) {
		t.Errorf("Sum(nil) after Write = %x, want %x", got, want)
	}
}
