package main

import (
	"coursework/internal/server"
	"flag"
	"log"
	"net/http"
	"time"
)

func main(){
	addr:=flag.String("addr","127.0.0.1:8080","адрес сервера")
	data:=flag.String("data","data","каталог данных")
	cert:=flag.String("cert","","TLS сертификат (необязательно)")
	key:=flag.String("tls-key","","TLS ключ (необязательно)")
	flag.Parse()
	s,err:=server.New(*data);if err!=nil{log.Fatal(err)}
	httpServer:=&http.Server{Addr:*addr,Handler:s.Handler(),ReadHeaderTimeout:5*time.Second,ReadTimeout:2*time.Minute,WriteTimeout:2*time.Minute,IdleTimeout:60*time.Second}
	log.Printf("Сервер слушает %s, каталог: %s",*addr,*data)
	if *cert!=""&&*key!=""{log.Fatal(httpServer.ListenAndServeTLS(*cert,*key))}
	if *cert!=""||*key!=""{log.Fatal("укажите одновременно -cert и -tls-key")}
	log.Fatal(httpServer.ListenAndServe())
}
