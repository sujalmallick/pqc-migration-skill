#include <openssl/ec.h>
#include <openssl/evp.h>

/* Allocating an empty key and loading a public point are not curve generation. */
EC_KEY *empty_key(void) {
    return EC_KEY_new();
}

EC_KEY *from_point(const EC_GROUP *group, const EC_POINT *point) {
    EC_KEY *key = EC_KEY_new();
    if (EC_KEY_set_group(key, group) != 1 || EC_KEY_set_public_key(key, point) != 1) {
        return NULL;
    }
    return key;
}
