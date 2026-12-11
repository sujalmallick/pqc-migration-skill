package main

import "crypto/mlkem"

func kem() {
    _ = mlkem.NewDecapsulationKey768
}
