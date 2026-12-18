package cryptography

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

const MaxFile = 32 << 20
const MaxContainer = MaxFile + 128

func deriveKeys(master,salt []byte, alg string) ([]byte,[]byte) {
	extract:=hmac.New(sha256.New,salt)
	extract.Write(master)
	prk:=extract.Sum(nil)
	expand:=func(label string) []byte {
		m:=hmac.New(sha256.New,prk)
		m.Write([]byte("CP431/v1/"+alg+"/"+label))
		m.Write([]byte{1})
		return m.Sum(nil)
	}
	return expand("encryption")[:16],expand("authentication")
}

func pad(data []byte, size int) []byte {
	n:=size-len(data)%size
	out:=make([]byte,len(data)+n)
	copy(out,data)
	for i:=len(data); i<len(out); i++ {out[i]=byte(n)}
	return out
}

func unpad(data []byte,size int) ([]byte,error) {
	if len(data)==0 || len(data)%size!=0 { return nil,errors.New("ошибка дополнения") }
	n:=int(data[len(data)-1])
	if n<1 || n>size || n>len(data) {return nil,errors.New("ошибка дополнения")}
	for _,v:=range data[len(data)-n:] {if int(v)!=n {return nil,errors.New("ошибка дополнения")}}
	return data[:len(data)-n],nil
}

func EncryptFile(data,master []byte,alg string) ([]byte,error) {
	if len(master)!=16 {return nil,errors.New("ключ должен содержать 16 байт")}
	if len(data)>MaxFile {return nil,errors.New("файл превышает 32 МиБ")}
	var id byte
	switch alg {case "rc5":id=5;case "rc6":id=6;default:return nil,errors.New("неизвестный алгоритм")}
	salt:=make([]byte,16)
	if _,err:=rand.Read(salt);err!=nil{return nil,err}
	key,macKey:=deriveKeys(master,salt,alg)
	c,err:=New(alg,key);if err!=nil{return nil,err}
	b:=c.BlockSize()
	iv:=make([]byte,b)
	if _,err=rand.Read(iv);err!=nil{return nil,err}
	result:=append([]byte("CP43"),1,id)
	result=append(result,salt...)
	result=append(result,iv...)
	p:=pad(data,b)
	prev:=iv
	for i:=0;i<len(p);i+=b {
		block:=make([]byte,b)
		for j:=range block {block[j]=p[i+j]^prev[j]}
		encrypted,err:=c.EncryptBlock(block);if err!=nil{return nil,err}
		result=append(result,encrypted...)
		prev=encrypted
	}
	m:=hmac.New(sha256.New,macKey);m.Write(result)
	return append(result,m.Sum(nil)...),nil
}

func DecryptFile(data,master []byte) ([]byte,string,error) {
	if len(master)!=16 {return nil,"",errors.New("ключ должен содержать 16 байт")}
	if len(data)<6+16+8+8+32 || len(data)>MaxContainer || !bytes.Equal(data[:4],[]byte("CP43")) || data[4]!=1 {
		return nil,"",errors.New("некорректный контейнер")
	}
	var alg string
	var b int
	switch data[5] {case 5:alg,b="rc5",8;case 6:alg,b="rc6",16;default:return nil,"",errors.New("неизвестный алгоритм контейнера")}
	start:=22+b
	end:=len(data)-32
	if end<=start || (end-start)%b!=0 {return nil,"",errors.New("повреждена длина контейнера")}
	key,macKey:=deriveKeys(master,data[6:22],alg)
	m:=hmac.New(sha256.New,macKey);m.Write(data[:end])
	if !hmac.Equal(m.Sum(nil),data[end:]) {return nil,"",errors.New("неверный ключ или повреждённый файл (HMAC)")}
	c,err:=New(alg,key);if err!=nil{return nil,"",err}
	prev:=data[22:start]
	out:=make([]byte,0,end-start)
	for i:=start;i<end;i+=b {
		block,err:=c.DecryptBlock(data[i:i+b]);if err!=nil{return nil,"",err}
		for j:=range block {block[j]^=prev[j]}
		out=append(out,block...)
		prev=data[i:i+b]
	}
	plain,err:=unpad(out,b)
	if err!=nil{return nil,"",fmt.Errorf("не удалось снять дополнение: %w",err)}
	if len(plain)>MaxFile{return nil,"",errors.New("файл превышает 32 МиБ")}
	return plain,alg,nil
}
