package main

import "golang.org/x/crypto/curve25519"

func main() {
	var priv, pub [32]byte
	curve25519.ScalarBaseMult(&pub, &priv)
}
