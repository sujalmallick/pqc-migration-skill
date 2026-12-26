package main

var algoLabels = map[string]string{
	"X25519": "ECC",
}

var algoNames = map[string][]string{
	"X25519": {"native X25519 recipient (age1...)", "native X25519 recipients (age1...)"},
}

const usage = `
  -pq=false                 Generate a classic X25519 key pair
`
