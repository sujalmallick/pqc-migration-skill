use x25519_dalek::{EphemeralSecret, PublicKey};

fn agree(peer: PublicKey) {
    let secret = EphemeralSecret::random_from_rng(rand_core::OsRng);
    let _shared = secret.diffie_hellman(&peer);
}
