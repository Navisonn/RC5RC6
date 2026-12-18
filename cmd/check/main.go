package main

import (
	"coursework/internal/cryptography"
	"fmt"
	"log"
)

func main() {
	for _,alg:=range []string{"rc5","rc6"} {
		c,err:=cryptography.New(alg,make([]byte,16));if err!=nil{log.Fatal(err)}
		encrypted,err:=c.EncryptBlock(make([]byte,c.BlockSize()));if err!=nil{log.Fatal(err)}
		decrypted,err:=c.DecryptBlock(encrypted);if err!=nil{log.Fatal(err)}
		fmt.Printf("%s ciphertext: %X\n%s decrypted:  %X\n",alg,encrypted,alg,decrypted)
	}
}
