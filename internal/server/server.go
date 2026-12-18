package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

const maxContainer = (32 << 20) + 128
const iterations = 600000

type Credentials struct { Login string `json:"login"`; Password string `json:"password"` }
type FileInfo struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64 `json:"size"`
}
type User struct {
	ID string `json:"id"`
	Salt []byte `json:"salt"`
	PasswordHash []byte `json:"password_hash"`
	Iterations int `json:"iterations"`
}
type database struct {
	Users map[string]User `json:"users"`
	Files map[string]map[string]FileInfo `json:"files"`
}
type session struct { UserID string; Expires time.Time }

type Server struct {
	root string
	mu sync.RWMutex
	db database
	tokens map[string]session
}

var loginPattern=regexp.MustCompile("^[a-zA-Z0-9_.-]{3,32}$")
var idPattern=regexp.MustCompile("^[a-f0-9]{32}$")

func randomHex(n int)(string,error){
	b:=make([]byte,n)
	if _,err:=rand.Read(b);err!=nil{return "",err}
	return hex.EncodeToString(b),nil
}

// PBKDF2-HMAC-SHA-256, один 32-байтовый блок (RFC 8018).
// У пользователя хранится только соль, количество итераций и результат.
func passwordHash(password string,salt []byte,count int) []byte {
	mac:=hmac.New(sha256.New,[]byte(password))
	mac.Write(salt)
	mac.Write([]byte{0,0,0,1})
	u:=mac.Sum(nil)
	hash:=append([]byte(nil),u...)
	for i:=1;i<count;i++{
		mac.Reset();mac.Write(u);u=mac.Sum(u[:0])
		for j:=range hash{hash[j]^=u[j]}
	}
	return hash
}

func New(root string)(*Server,error){
	root,err:=filepath.Abs(root);if err!=nil{return nil,err}
	if err=os.MkdirAll(filepath.Join(root,"users"),0700);err!=nil{return nil,err}
	s:=&Server{root:root,tokens:map[string]session{},db:database{Users:map[string]User{},Files:map[string]map[string]FileInfo{}}}
	b,err:=os.ReadFile(filepath.Join(root,"metadata.json"))
	if err==nil {
		if err=json.Unmarshal(b,&s.db);err!=nil{return nil,fmt.Errorf("повреждены метаданные: %w",err)}
		if s.db.Users==nil{s.db.Users=map[string]User{}}
		if s.db.Files==nil{s.db.Files=map[string]map[string]FileInfo{}}
	}else if !errors.Is(err,os.ErrNotExist){return nil,err}
	return s,nil
}

// Вызывается только под блокировкой записи. Сохраняем через временный файл.
func(s *Server) saveLocked() error{
	b,err:=json.MarshalIndent(s.db,"","  ");if err!=nil{return err}
	f,err:=os.CreateTemp(s.root,"metadata-*.tmp");if err!=nil{return err}
	defer os.Remove(f.Name())
	if _,err=f.Write(b);err!=nil{f.Close();return err}
	if err=f.Sync();err!=nil{f.Close();return err}
	if err=f.Close();err!=nil{return err}
	return os.Rename(f.Name(),filepath.Join(s.root,"metadata.json"))
}

func writeJSON(w http.ResponseWriter,status int,v any){
	w.Header().Set("Content-Type","application/json; charset=utf-8")
	w.WriteHeader(status)
	if err:=json.NewEncoder(w).Encode(v);err!=nil{log.Print(err)}
}
func fail(w http.ResponseWriter,status int,msg string){writeJSON(w,status,map[string]string{"error":msg})}
func internal(w http.ResponseWriter,err error){log.Print(err);fail(w,500,"внутренняя ошибка сервера")}

func readCredentials(w http.ResponseWriter,r *http.Request)(Credentials,bool){
	var c Credentials
	r.Body=http.MaxBytesReader(w,r.Body,4096)
	dec:=json.NewDecoder(r.Body);dec.DisallowUnknownFields()
	if err:=dec.Decode(&c);err!=nil {fail(w,400,"некорректный JSON");return c,false}
	var extra any
	if err:=dec.Decode(&extra);err!=io.EOF{fail(w,400,"лишние данные в запросе");return c,false}
	if !loginPattern.MatchString(c.Login)||len(c.Password)<8||len(c.Password)>256{
		fail(w,400,"логин: 3–32 латинских символа, цифры или _.-; пароль: 8–256 байт")
		return c,false
	}
	return c,true
}

func(s *Server) register(w http.ResponseWriter,r *http.Request){
	if r.Method!="POST"{fail(w,405,"требуется POST");return}
	c,ok:=readCredentials(w,r);if !ok{return}
	s.mu.RLock();_,exists:=s.db.Users[c.Login];s.mu.RUnlock()
	if exists{fail(w,409,"логин уже занят");return}
	id,err:=randomHex(16);if err!=nil{internal(w,err);return}
	salt:=make([]byte,16);if _,err=rand.Read(salt);err!=nil{internal(w,err);return}
	user:=User{ID:id,Salt:salt,PasswordHash:passwordHash(c.Password,salt,iterations),Iterations:iterations}
	s.mu.Lock();defer s.mu.Unlock()
	if _,exists=s.db.Users[c.Login];exists{fail(w,409,"логин уже занят");return}
	s.db.Users[c.Login]=user
	s.db.Files[id]=map[string]FileInfo{}
	if err=s.saveLocked();err!=nil{delete(s.db.Users,c.Login);delete(s.db.Files,id);internal(w,err);return}
	writeJSON(w,201,map[string]string{"message":"пользователь зарегистрирован"})
}

func(s *Server) login(w http.ResponseWriter,r *http.Request){
	if r.Method!="POST"{fail(w,405,"требуется POST");return}
	c,ok:=readCredentials(w,r);if !ok{return}
	s.mu.RLock();u,exists:=s.db.Users[c.Login];s.mu.RUnlock()
	if !exists {u=User{Salt:make([]byte,16),PasswordHash:make([]byte,32),Iterations:iterations}}
	actual:=passwordHash(c.Password,u.Salt,u.Iterations)
	if !exists||!hmac.Equal(actual,u.PasswordHash){fail(w,401,"неверный логин или пароль");return}
	token,err:=randomHex(32);if err!=nil{internal(w,err);return}
	s.mu.Lock()
	now:=time.Now()
	for t,v:=range s.tokens{if now.After(v.Expires){delete(s.tokens,t)}}
	s.tokens[token]=session{UserID:u.ID,Expires:now.Add(24*time.Hour)}
	s.mu.Unlock()
	writeJSON(w,200,map[string]string{"token":token})
}

func(s *Server) authorize(w http.ResponseWriter,r *http.Request)(string,bool){
	h:=r.Header.Get("Authorization")
	if !strings.HasPrefix(h,"Bearer "){fail(w,401,"необходим токен");return "",false}
	s.mu.RLock();v,ok:=s.tokens[strings.TrimPrefix(h,"Bearer ")];s.mu.RUnlock()
	if !ok||time.Now().After(v.Expires){fail(w,401,"токен недействителен; войдите снова");return "",false}
	return v.UserID,true
}

func(s *Server) files(w http.ResponseWriter,r *http.Request){
	uid,ok:=s.authorize(w,r);if !ok{return}
	switch r.Method{
	case "GET":s.list(w,uid)
	case "POST":s.upload(w,r,uid)
	default:fail(w,405,"требуется GET или POST")
	}
}
func(s *Server) list(w http.ResponseWriter,uid string){
	s.mu.RLock()
	items:=make([]FileInfo,0,len(s.db.Files[uid]))
	for _,f:=range s.db.Files[uid]{items=append(items,f)}
	s.mu.RUnlock()
	sort.Slice(items,func(i,j int)bool{return items[i].ID<items[j].ID})
	writeJSON(w,200,items)
}

func(s *Server) diskPath(uid,id string)string{return filepath.Join(s.root,"users",uid,id+".bin")}
func(s *Server) upload(w http.ResponseWriter,r *http.Request,uid string){
	// Имя пользователя передаётся только как метаданные, физический путь формирует сервер.
	name:=r.URL.Query().Get("name")
	if name==""||len(name)>512||name=="."||name==".."||strings.ContainsAny(name,"/\\\x00"){fail(w,400,"некорректное имя файла");return}
	id,err:=randomHex(16);if err!=nil{internal(w,err);return}
	dir:=filepath.Join(s.root,"users",uid)
	if err=os.MkdirAll(dir,0700);err!=nil{internal(w,err);return}
	tmp,err:=os.CreateTemp(dir,"upload-*.tmp");if err!=nil{internal(w,err);return}
	defer os.Remove(tmp.Name())
	r.Body=http.MaxBytesReader(w,r.Body,maxContainer)
	n,err:=io.Copy(tmp,r.Body)
	closeErr:=tmp.Close()
	if err!=nil{
		var tooBig *http.MaxBytesError
		if errors.As(err,&tooBig){fail(w,413,"файл слишком большой")}else{fail(w,400,"ошибка чтения файла")}
		return
	}
	if closeErr!=nil{internal(w,closeErr);return}
	if n==0{fail(w,400,"контейнер пуст");return}
	path:=s.diskPath(uid,id)
	meta:=FileInfo{ID:id,Name:name,Path:"/users/"+uid+"/"+id+".bin",Size:n}
	s.mu.Lock();defer s.mu.Unlock()
	if err=os.Rename(tmp.Name(),path);err!=nil{internal(w,err);return}
	if s.db.Files[uid]==nil{s.db.Files[uid]=map[string]FileInfo{}}
	s.db.Files[uid][id]=meta
	if err=s.saveLocked();err!=nil{delete(s.db.Files[uid],id);os.Remove(path);internal(w,err);return}
	writeJSON(w,201,meta)
}

func(s *Server) file(w http.ResponseWriter,r *http.Request){
	uid,ok:=s.authorize(w,r);if !ok{return}
	id:=strings.TrimPrefix(r.URL.Path,"/api/files/")
	if !idPattern.MatchString(id){fail(w,404,"файл не найден");return}
	switch r.Method{
	case "GET":
		s.mu.RLock()
		_,exists:=s.db.Files[uid][id]
		if !exists{s.mu.RUnlock();fail(w,404,"файл не найден");return}
		f,err:=os.Open(s.diskPath(uid,id))
		if err!=nil{s.mu.RUnlock();internal(w,err);return}
		// Держим блокировку чтения, чтобы DELETE не удалил открытый файл на Windows.
		defer s.mu.RUnlock();defer f.Close()
		w.Header().Set("Content-Type","application/octet-stream")
		if _,err=io.Copy(w,f);err!=nil{log.Print(err)}
	case "DELETE":
		s.mu.Lock();defer s.mu.Unlock()
		meta,exists:=s.db.Files[uid][id]
		if !exists{fail(w,404,"файл не найден");return}
		path:=s.diskPath(uid,id)
		trash:=path+".deleting"
		if err:=os.Rename(path,trash);err!=nil{internal(w,err);return}
		delete(s.db.Files[uid],id)
		if err:=s.saveLocked();err!=nil{
			s.db.Files[uid][id]=meta
			if e:=os.Rename(trash,path);e!=nil{log.Print(e)}
			internal(w,err);return
		}
		if err:=os.Remove(trash);err!=nil{log.Print(err)}
		w.WriteHeader(204)
	default:fail(w,405,"требуется GET или DELETE")
	}
}

func(s *Server) Handler()http.Handler{
	mux:=http.NewServeMux()
	mux.HandleFunc("/api/register",s.register)
	mux.HandleFunc("/api/login",s.login)
	mux.HandleFunc("/api/files",s.files)
	mux.HandleFunc("/api/files/",s.file)
	return mux
}
