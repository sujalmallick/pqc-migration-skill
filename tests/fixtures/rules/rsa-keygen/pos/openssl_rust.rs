use openssl::rsa::Rsa;

fn make_key() {
    Rsa::generate(2048).expect("key generation");
}

fn make_key_qualified() {
    openssl::rsa::Rsa::generate(3072).expect("key generation");
}
