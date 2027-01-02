#include <openssl/ec.h>
#include <openssl/evp.h>

EC_KEY *curve_key(void) {
    EC_KEY *key = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    return key;
}

EVP_PKEY_CTX *ec_keygen_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
}

EVP_PKEY_CTX *ed25519_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
}
