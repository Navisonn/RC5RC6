package server

import (
	"bytes"
	"coursework/internal/cryptography"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProtocol(t *testing.T){
	root:=t.TempDir()
	s,err:=New(root);if err!=nil{t.Fatal(err)}
	ts:=httptest.NewServer(s.Handler());defer ts.Close()
	request:=func(method,path,token string,b []byte,want int)[]byte{
		t.Helper()
		req,err:=http.NewRequest(method,ts.URL+path,bytes.NewReader(b));if err!=nil{t.Fatal(err)}
		if token!=""{req.Header.Set("Authorization","Bearer "+token)}
		resp,err:=http.DefaultClient.Do(req);if err!=nil{t.Fatal(err)}
		defer resp.Body.Close()
		body,err:=io.ReadAll(resp.Body);if err!=nil{t.Fatal(err)}
		if resp.StatusCode!=want{t.Fatalf("%s %s status=%d want=%d: %s",method,path,resp.StatusCode,want,body)}
		return body
	}
	cred:=[]byte(`{"login":"alice","password":"password123"}`)
	request("GET","/api/files","",nil,401)
	request("POST","/api/register","",cred,201)
	request("POST","/api/register","",cred,409)
	request("POST","/api/login","",[]byte(`{"login":"alice","password":"incorrect"}`),401)
	login:=func(c []byte)string{
		result:=map[string]string{}
		if err:=json.Unmarshal(request("POST","/api/login","",c,200),&result);err!=nil{t.Fatal(err)}
		if result["token"]==""{t.Fatal("no token")}
		return result["token"]
	}
	token:=login(cred)
	bob:=[]byte(`{"login":"bob","password":"password456"}`)
	request("POST","/api/register","",bob,201)
	tokenBob:=login(bob)
	for _,alg:=range []string{"rc5","rc6"}{
		key:=[]byte("0123456789abcdef")
		plain:=[]byte("example file: "+alg)
		cipher,err:=cryptography.EncryptFile(plain,key,alg);if err!=nil{t.Fatal(err)}
		var info FileInfo
		if err=json.Unmarshal(request("POST","/api/files?name=example.txt",token,cipher,201),&info);err!=nil{t.Fatal(err)}
		if info.Size!=int64(len(cipher))||info.ID==""{t.Fatal("wrong metadata")}
		var list []FileInfo
		if err=json.Unmarshal(request("GET","/api/files",token,nil,200),&list);err!=nil||len(list)!=1{t.Fatalf("list=%v err=%v",list,err)}
		request("GET","/api/files/"+info.ID,tokenBob,nil,404)
		request("DELETE","/api/files/"+info.ID,tokenBob,nil,404)
		download:=request("GET","/api/files/"+info.ID,token,nil,200)
		back,_,err:=cryptography.DecryptFile(download,key);if err!=nil||!bytes.Equal(back,plain){t.Fatal("download mismatch",err)}
		request("DELETE","/api/files/"+info.ID,token,nil,204)
		request("GET","/api/files/"+info.ID,token,nil,404)
	}
	reopened,err:=New(root);if err!=nil{t.Fatal(err)}
	if _,ok:=reopened.db.Users["alice"];!ok{t.Fatal("user not persisted")}
}

func TestPasswordHash(t *testing.T) {
	want := []byte{0xae,0x4d,0x0c,0x95,0xaf,0x6b,0x46,0xd3,0x2d,0x0a,0xdf,0xf9,0x28,0xf0,0x6d,0xd0,0x2a,0x30,0x3f,0x8e,0xf3,0xc2,0x51,0xdf,0xd6,0xe2,0xd8,0x5a,0x95,0x47,0x4c,0x43}
	if got := passwordHash("password", []byte("salt"), 2); !bytes.Equal(got, want) {
		t.Fatalf("PBKDF2 = %x", got)
	}
}
