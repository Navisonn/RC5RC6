package cryptography

import (
	"encoding/binary"
	"errors"
)

type SymmetricCipher interface {
	BlockSize() int
	EncryptBlock(src []byte) ([]byte, error)
	DecryptBlock(src []byte) ([]byte, error)
}

func New(algorithm string, key []byte) (SymmetricCipher, error) {
	switch algorithm {
	case "rc5":
		return NewRC5(key)
	case "rc6":
		return NewRC6(key)
	default:
		return nil, errors.New("неизвестный алгоритм")
	}
}

func rotl(x, n uint32) uint32 {
	n &= 31
	return (x << n) | (x >> ((32 - n) & 31))
}
func rotr(x, n uint32) uint32 {
	n &= 31
	return (x >> n) | (x << ((32 - n) & 31))
}

func keyWords(key []byte) []uint32 {
	l := make([]uint32, (len(key)+3)/4)
	for i := len(key)-1; i >= 0; i-- {
		l[i/4] = (l[i/4] << 8) + uint32(key[i])
	}
	return l
}

func expandKey(key []byte, rounds, extraWords int) []uint32 {
	l := keyWords(key)
	t := 2*rounds + extraWords
	s := make([]uint32, t)
	s[0] = 0xb7e15163
	for i := 1; i < t; i++ {
		s[i] = s[i-1] + 0x9e3779b9
	}
	var a, b uint32
	i, j := 0, 0
	v := t
	if len(l) > v { v = len(l) }
	for k := 0; k < 3*v; k++ {
		a = rotl(s[i]+a+b, 3)
		s[i] = a
		b = rotl(l[j]+a+b, a+b)
		l[j] = b
		i = (i+1)%t
		j = (j+1)%len(l)
	}
	return s
}

type RC5 struct { s []uint32 }

func NewRC5(key []byte) (*RC5, error) {
	if len(key) != 16 { return nil, errors.New("ключ RC5 должен содержать 16 байт") }
	return &RC5{s: expandKey(key,12,2)}, nil
}

func (c *RC5) BlockSize() int { return 8 }

func (c *RC5) EncryptBlock(src []byte) ([]byte,error) {
	if len(src) != 8 { return nil, errors.New("блок RC5 должен содержать 8 байт") }
	a := binary.LittleEndian.Uint32(src[0:4]) + c.s[0]
	b := binary.LittleEndian.Uint32(src[4:8]) + c.s[1]
	for i:=1; i<=12; i++ {
		a = rotl(a^b,b) + c.s[2*i]
		b = rotl(b^a,a) + c.s[2*i+1]
	}
	out := make([]byte,8)
	binary.LittleEndian.PutUint32(out[0:4],a)
	binary.LittleEndian.PutUint32(out[4:8],b)
	return out,nil
}

func (c *RC5) DecryptBlock(src []byte) ([]byte,error) {
	if len(src) != 8 { return nil, errors.New("блок RC5 должен содержать 8 байт") }
	a := binary.LittleEndian.Uint32(src[0:4])
	b := binary.LittleEndian.Uint32(src[4:8])
	for i:=12; i>=1; i-- {
		b = rotr(b-c.s[2*i+1],a)^a
		a = rotr(a-c.s[2*i],b)^b
	}
	b -= c.s[1]
	a -= c.s[0]
	out := make([]byte,8)
	binary.LittleEndian.PutUint32(out[0:4],a)
	binary.LittleEndian.PutUint32(out[4:8],b)
	return out,nil
}

type RC6 struct { s []uint32 }

func NewRC6(key []byte) (*RC6,error) {
	if len(key)!=16 { return nil,errors.New("ключ RC6 должен содержать 16 байт") }
	return &RC6{s:expandKey(key,20,4)},nil
}

func (c *RC6) BlockSize() int { return 16 }

func (c *RC6) EncryptBlock(src []byte) ([]byte,error) {
	if len(src)!=16 { return nil,errors.New("блок RC6 должен содержать 16 байт") }
	a:=binary.LittleEndian.Uint32(src[0:4])
	b:=binary.LittleEndian.Uint32(src[4:8])+c.s[0]
	cc:=binary.LittleEndian.Uint32(src[8:12])
	d:=binary.LittleEndian.Uint32(src[12:16])+c.s[1]
	for i:=1; i<=20; i++ {
		t:=rotl(b*(2*b+1),5)
		u:=rotl(d*(2*d+1),5)
		a=rotl(a^t,u)+c.s[2*i]
		cc=rotl(cc^u,t)+c.s[2*i+1]
		a,b,cc,d=b,cc,d,a
	}
	a+=c.s[42]
	cc+=c.s[43]
	out:=make([]byte,16)
	binary.LittleEndian.PutUint32(out[0:4],a)
	binary.LittleEndian.PutUint32(out[4:8],b)
	binary.LittleEndian.PutUint32(out[8:12],cc)
	binary.LittleEndian.PutUint32(out[12:16],d)
	return out,nil
}

func (c *RC6) DecryptBlock(src []byte) ([]byte,error) {
	if len(src)!=16 { return nil,errors.New("блок RC6 должен содержать 16 байт") }
	a:=binary.LittleEndian.Uint32(src[0:4])-c.s[42]
	b:=binary.LittleEndian.Uint32(src[4:8])
	cc:=binary.LittleEndian.Uint32(src[8:12])-c.s[43]
	d:=binary.LittleEndian.Uint32(src[12:16])
	for i:=20; i>=1; i-- {
		a,b,cc,d=d,a,b,cc
		u:=rotl(d*(2*d+1),5)
		t:=rotl(b*(2*b+1),5)
		cc=rotr(cc-c.s[2*i+1],t)^u
		a=rotr(a-c.s[2*i],u)^t
	}
	d-=c.s[1]
	b-=c.s[0]
	out:=make([]byte,16)
	binary.LittleEndian.PutUint32(out[0:4],a)
	binary.LittleEndian.PutUint32(out[4:8],b)
	binary.LittleEndian.PutUint32(out[8:12],cc)
	binary.LittleEndian.PutUint32(out[12:16],d)
	return out,nil
}

var _ SymmetricCipher = (*RC5)(nil)
var _ SymmetricCipher = (*RC6)(nil)
