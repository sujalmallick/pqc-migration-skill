package main
func verify(pub, hash, r, s any) {
    _ = dsa.Verify(pub, hash, r, s)
}
