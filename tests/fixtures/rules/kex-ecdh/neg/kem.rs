use ml_kem::{MlKem768, KemCore};
use aes_gcm::{Aes256Gcm, KeyInit};

fn wrap(key: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    let _ = cipher;
    Vec::new()
}
