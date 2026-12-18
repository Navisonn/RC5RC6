package main

import (
	"bufio"
	"bytes"
	"context"
	"coursework/internal/cryptography"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type fileInfo struct {
	ID string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
	Size int64 `json:"size"`
}

type client struct {
	base string
	http *http.Client
	mu sync.RWMutex
	token string
}

func(c *client) request(method,path,token string,body []byte,contentType string)([]byte,error){
	ctx,cancel:=context.WithTimeout(context.Background(),2*time.Minute);defer cancel()
	req,err:=http.NewRequestWithContext(ctx,method,c.base+path,bytes.NewReader(body));if err!=nil{return nil,err}
	if token!=""{req.Header.Set("Authorization","Bearer "+token)}
	if contentType!=""{req.Header.Set("Content-Type",contentType)}
	resp,err:=c.http.Do(req);if err!=nil{return nil,err}
	defer resp.Body.Close()
	data,err:=io.ReadAll(io.LimitReader(resp.Body,int64(cryptography.MaxContainer)+1));if err!=nil{return nil,err}
	if len(data)>cryptography.MaxContainer{return nil,errors.New("слишком большой ответ сервера")}
	if resp.StatusCode<200||resp.StatusCode>=300{
		var v struct{Error string `json:"error"`}
		if json.Unmarshal(data,&v)==nil&&v.Error!=""{return nil,fmt.Errorf("HTTP %d: %s",resp.StatusCode,v.Error)}
		return nil,fmt.Errorf("HTTP %d",resp.StatusCode)
	}
	return data,nil
}
func(c *client) getToken()string{c.mu.RLock();defer c.mu.RUnlock();return c.token}
func(c *client) setToken(t string){c.mu.Lock();defer c.mu.Unlock();c.token=t}

func readFileLimited(path string)([]byte,error){
	f,err:=os.Open(path);if err!=nil{return nil,err};defer f.Close()
	b,err:=io.ReadAll(io.LimitReader(f,int64(cryptography.MaxFile)+1))
	if err!=nil{return nil,err}
	if len(b)>cryptography.MaxFile{return nil,errors.New("максимальный размер файла 32 МиБ")}
	return b,nil
}

func saveNew(path string,data []byte)error{
	f,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
	if err!=nil{return err}
	if _,err=f.Write(data);err!=nil{f.Close();os.Remove(path);return err}
	if err=f.Close();err!=nil{os.Remove(path);return err}
	return nil
}

func main(){
	addr:=flag.String("server","http://127.0.0.1:8080","URL сервера")
	flag.Parse()
	c:=&client{base:strings.TrimRight(*addr,"/"),http:&http.Client{
		Timeout:2*time.Minute,
		CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
	}}
	scanner:=bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte,4096),1<<20)
	lines:=make(chan string)
	scanErr:=make(chan error,1)
	go func(){
		defer close(lines)
		for scanner.Scan(){lines<-scanner.Text()}
		scanErr<-scanner.Err()
	}()
	results:=make(chan string,32)
	var wg sync.WaitGroup
	var authPending bool
	jobs:=0
	ask:=func(prompt string)(string,bool){
		fmt.Print(prompt)
		for{
			select{
			case line,ok:=<-lines:
				if !ok{return "",false}
				return strings.TrimSpace(line),true
			case msg:=<-results:
				jobs--
				fmt.Printf("\n%s\n%s",msg,prompt)
			}
		}
	}
	keyInput:=func()([]byte,bool){
		line,ok:=ask("Ключ (32 HEX-символа): ")
		if !ok{return nil,false}
		k,err:=hex.DecodeString(line)
		if err!=nil||len(k)!=16{fmt.Println("Ошибка: нужен ключ из 32 шестнадцатеричных символов.");return nil,false}
		return k,true
	}
	start:=func(name string,fn func()(string,error)){
		jobs++
		wg.Add(1)
		go func(){
			defer wg.Done()
			msg,err:=fn()
			if err!=nil{results<-fmt.Sprintf("[%s] Ошибка: %v",name,err);return}
			results<-fmt.Sprintf("[%s] %s",name,msg)
		}()
	}
	fmt.Println("Курсовой проект 4.31 — RC5 / RC6")
	fmt.Println("Сервер:",c.base)
	menu:= "\n1. Регистрация\n2. Вход\n3. Список файлов\n4. Зашифровать и загрузить\n5. Скачать и расшифровать\n6. Удалить файл\n7. Выйти из аккаунта\n0. Завершить программу\nВыбор: "
loop:
	for {
		choice,ok:=ask(menu);if !ok{break}
		if choice=="0"{break}
		if jobs>=16{fmt.Println("Слишком много фоновых задач; дождитесь результата.");continue}
		if choice=="1"||choice=="2"{
			// Запрещаем параллельные смены аккаунта.
			if authPending {
				fmt.Println("Дождитесь завершения предыдущего запроса входа/регистрации.")
				continue
			}
			login,ok:=ask("Логин: ");if !ok{break loop}
			password,ok:=ask("Пароль: ");if !ok{break loop}
			payload,err:=json.Marshal(map[string]string{"login":login,"password":password});if err!=nil{fmt.Println(err);continue}
			if choice=="1"{
				start("Регистрация",func()(string,error){
					_,err:=c.request("POST","/api/register","",payload,"application/json")
					return "Готово. Теперь выполните вход.",err
				})
			}else{
				// Вход запускается асинхронно; ожидаем его завершения, прежде чем
				// разрешать операции, требующие токен.
				authPending=true
				start("Вход",func()(string,error){
					data,err:=c.request("POST","/api/login","",payload,"application/json");if err!=nil{return "",err}
					var v struct{Token string `json:"token"`}
					if err=json.Unmarshal(data,&v);err!=nil{return "",err}
					if v.Token==""{return "",errors.New("сервер не вернул токен")}
					c.setToken(v.Token)
					return "Авторизация выполнена.",nil
				})
				for authPending{
					msg:=<-results;jobs--;fmt.Println(msg)
					if strings.HasPrefix(msg,"[Вход]"){authPending=false}
				}
			}
			continue
		}
		if choice=="7"{
			c.setToken("");fmt.Println("Токен удалён из памяти клиента. Уже запущенные задачи завершаются.")
			continue
		}
		if choice!="3"&&choice!="4"&&choice!="5"&&choice!="6"{fmt.Println("Неизвестная команда.");continue}
		token:=c.getToken()
		if token==""{fmt.Println("Сначала выполните вход.");continue}
		switch choice{
		case "3":
			start("Список",func()(string,error){
				data,err:=c.request("GET","/api/files",token,nil,"");if err!=nil{return "",err}
				var list []fileInfo
				if err=json.Unmarshal(data,&list);err!=nil{return "",err}
				if len(list)==0{return "Файлов нет.",nil}
				var out strings.Builder
				for _,f:=range list{fmt.Fprintf(&out,"\nID: %s\nИмя: %s\nПуть: %s\nРазмер: %d байт\n",f.ID,f.Name,f.Path,f.Size)}
				return out.String(),nil
			})
		case "4":
			path,ok:=ask("Путь к исходному файлу: ");if !ok{break loop}
			path=strings.Trim(path,"\"")
			alg,ok:=ask("Алгоритм (rc5 или rc6): ");if !ok{break loop}
			alg=strings.ToLower(alg)
			if alg!="rc5"&&alg!="rc6"{fmt.Println("Неизвестный алгоритм.");continue}
			key,ok:=keyInput();if !ok{continue}
			start("Загрузка",func()(string,error){
				plain,err:=readFileLimited(path);if err!=nil{return "",err}
				container,err:=cryptography.EncryptFile(plain,key,alg);if err!=nil{return "",err}
				data,err:=c.request("POST","/api/files?name="+url.QueryEscape(filepath.Base(path)),token,container,"application/octet-stream")
				if err!=nil{return "",err}
				var f fileInfo
				if err=json.Unmarshal(data,&f);err!=nil{return "",err}
				return fmt.Sprintf("Файл загружен. ID: %s, размер: %d байт",f.ID,f.Size),nil
			})
		case "5":
			id,ok:=ask("ID файла из списка: ");if !ok{break loop}
			path,ok:=ask("Куда сохранить расшифрованный файл: ");if !ok{break loop}
			path=strings.Trim(path,"\"")
			key,ok:=keyInput();if !ok{continue}
			if !validID(id){fmt.Println("Некорректный ID.");continue}
			start("Скачивание",func()(string,error){
				container,err:=c.request("GET","/api/files/"+id,token,nil,"");if err!=nil{return "",err}
				plain,alg,err:=cryptography.DecryptFile(container,key);if err!=nil{return "",err}
				if err=saveNew(path,plain);err!=nil{return "",err}
				return fmt.Sprintf("Файл расшифрован (%s) и сохранён: %s",alg,path),nil
			})
		case "6":
			id,ok:=ask("ID удаляемого файла: ");if !ok{break loop}
			if !validID(id){fmt.Println("Некорректный ID.");continue}
			confirm,ok:=ask("Удалить файл с сервера? (да/нет): ");if !ok{break loop}
			if strings.ToLower(confirm)!="да"{fmt.Println("Отменено.");continue}
			start("Удаление",func()(string,error){_,err:=c.request("DELETE","/api/files/"+id,token,nil,"");return "Файл удалён.",err})
		}
	}
	for jobs>0{fmt.Println(<-results);jobs--}
	wg.Wait()
	select{case err:=<-scanErr:if err!=nil{fmt.Println("Ошибка ввода:",err)};default:}
	fmt.Println("Работа завершена.")
}

func validID(s string)bool{
	if len(s)!=32{return false}
	_,err:=hex.DecodeString(s);return err==nil&&s==strings.ToLower(s)
}
