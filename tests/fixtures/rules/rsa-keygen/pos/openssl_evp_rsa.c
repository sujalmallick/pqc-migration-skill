#include <openssl/evp.h>

EVP_PKEY_CTX *rsa_keygen_context(void) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0) {
        return NULL;
    }
    return ctx;
}

EVP_PKEY_CTX *rsa_pss_keygen_context(void) {
    return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA_PSS, NULL);
}
