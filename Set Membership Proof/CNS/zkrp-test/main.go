package main

import (
	"crypto/rand"
	"fmt"

	"github.com/ing-bank/zkrp/ccs08"
	"github.com/ing-bank/zkrp/crypto/bn256"
)

func main() {
	// Verifier sets up a public set Φ
	set := []int64{10, 20, 30, 40}
	params, err := ccs08.SetupSet(set)
	if err != nil {
		panic(err)
	}

	// Prover picks a secret value in the set
	secret := int64(10)

	// Create a random blinding r for the commitment
	r, _ := rand.Int(rand.Reader, bn256.Order)

	// Prover generates membership proof
	proof, err := ccs08.ProveSet(secret, r, params)
	if err != nil {
		fmt.Println(" Failed to generate proof:", err)
		return
	}

	// Verifier checks proof
	valid, err := ccs08.VerifySet(&proof, &params)
	if err != nil {
		fmt.Println(" Verification error:", err)
		return
	}

	if valid {
		fmt.Println(" Proof verified! Secret is in the set.")
	} else {
		fmt.Println(" Proof failed! Secret NOT in the set.")
	}
}
