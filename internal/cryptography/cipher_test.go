package cryptography

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestVectors(t *testing.T) {
	vectors:=[]struct{alg,key,plain,cipher string}{
		{"rc5","00000000000000000000000000000000","0000000000000000","21a5dbee154b8f6d"},
		{"rc5","915f4619be41b2516355a50110a9ce91","21a5dbee154b8f6d","f7c013ac5b2b8952"},
		{"rc6","00000000000000000000000000000000","00000000000000000000000000000000","8fc3a53656b1f778c129df4e9848a41e"},
		{"rc6","0123456789abcdef0112233445566778","02132435465768798a9bacbdcedfe0f1","524e192f4715c6231f51f6367ea43f18"},
	}
	for _,v:=range vectors {
		t.Run(v.alg+"/"+v.key,func(t *testing.T){
			k,_:=hex.DecodeString(v.key); p,_:=hex.DecodeString(v.plain); want,_:=hex.DecodeString(v.cipher)
			c,err:=New(v.alg,k);if err!=nil{t.Fatal(err)}
			got,err:=c.EncryptBlock(p);if err!=nil||!bytes.Equal(got,want){t.Fatalf("encrypt=%x err=%v want=%x",got,err,want)}
			dec,err:=c.DecryptBlock(want);if err!=nil||!bytes.Equal(dec,p){t.Fatalf("decrypt=%x err=%v",dec,err)}
		})
	}
}

func TestFile(t *testing.T) {
	k:=[]byte("0123456789abcdef")
	for _,alg:=range []string{"rc5","rc6"} {
		for _,n:=range []int{0,1,7,8,9,15,16,17,1024,10001} {
			p:=make([]byte,n);for i:=range p{p[i]=byte(i)}
			a,err:=EncryptFile(p,k,alg);if err!=nil{t.Fatal(err)}
			b,err:=EncryptFile(p,k,alg);if err!=nil||bytes.Equal(a,b){t.Fatal("salt/IV not random")}
			back,used,err:=DecryptFile(a,k);if err!=nil||used!=alg||!bytes.Equal(p,back){t.Fatalf("%s len=%d %v",alg,n,err)}
			if _,_,err=DecryptFile(a,[]byte("fedcba9876543210"));err==nil{t.Fatal("wrong key accepted")}
			a[len(a)-1]^=1
			if _,_,err=DecryptFile(a,k);err==nil{t.Fatal("corrupt tag accepted")}
		}
	}
}

func TestInvalid(t *testing.T) {
	if _,err:=New("rc5",[]byte{1});err==nil{t.Fatal("short key")}
	c,_:=New("rc6",make([]byte,16))
	if _,err:=c.EncryptBlock([]byte{1});err==nil{t.Fatal("short block")}
	for n:=0;n<70;n++ {if _,_,err:=DecryptFile(make([]byte,n),make([]byte,16));err==nil{t.Fatal("invalid container")}}
}
