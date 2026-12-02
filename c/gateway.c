#include <openssl/evp.h>
#include <openssl/ssl.h>

/* Session tickets for the 2012 client fleet. */
const EVP_CIPHER *ticket_cipher(void) {
    return EVP_des_ede3_cbc();
}

void configure(SSL_CTX *ctx) {
    SSL_CTX_set_min_proto_version(ctx, TLS1_VERSION);
}
