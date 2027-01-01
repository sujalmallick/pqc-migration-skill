use openssl::pkey::PKey;
use openssl::rsa::{Padding, Rsa};

fn load_public(pem: &[u8]) -> Rsa {
    Rsa::public_key_from_pem(pem).expect("parse public key")
}

fn load_private(pem: &[u8]) -> Rsa {
    Rsa::private_key_from_pem(pem).expect("parse private key")
}

fn decrypt(pem: &[u8], ciphertext: &[u8], out: &mut [u8]) -> usize {
    let key = Rsa::private_key_from_pem(pem).expect("parse private key");
    let pkey = PKey::from_rsa(key).expect("wrap key");
    let rsa = pkey.rsa().expect("unwrap rsa");
    rsa.private_decrypt(ciphertext, out, Padding::PKCS1).expect("decrypt")
}
