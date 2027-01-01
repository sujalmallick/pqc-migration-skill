use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;

fn make_ec_key() {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("group");
    EcKey::generate(&group).expect("key generation");
}

fn make_ec_key_qualified() {
    openssl::ec::EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).expect("group"))
        .expect("key generation");
}
