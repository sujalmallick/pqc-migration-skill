use openssl::ec::EcKey;

fn load_public(der: &[u8]) -> EcKey {
    EcKey::public_key_from_der(der).expect("parse public key")
}

fn load_private(der: &[u8]) -> EcKey {
    EcKey::private_key_from_der(der).expect("parse private key")
}

fn load_public_pem(pem: &[u8]) -> EcKey {
    EcKey::public_key_from_pem(pem).expect("parse public key")
}
