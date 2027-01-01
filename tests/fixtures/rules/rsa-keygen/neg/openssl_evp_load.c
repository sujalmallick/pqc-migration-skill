#include <openssl/evp.h>

/* Loading an existing key, and a MAC context: neither generates an RSA key. */
EVP_PKEY_CTX *load_rsa_context(EVP_PKEY *key) {
    return EVP_PKEY_CTX_new(key, NULL);
}

EVP_PKEY_CTX *hmac_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_HMAC, NULL);
}
