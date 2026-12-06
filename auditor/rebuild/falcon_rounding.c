/* Falcon keygen and sign under one C rounding mode, from fixed random streams. One process per run.
 *   falcon_rounding ALG KEYGEN_MODE SIGN_MODE KEYGEN_STREAM_FILE SIGN_STREAM_FILE
 * ALG: Falcon-512 or Falcon-padded-512. Modes: 0 nearest, 1 downward, 2 upward, 3 toward zero (set with fesetround).
 * The stream files hold the bytes the library will draw as randomness (the wrapper writes SHAKE256 output), read as one
 * continuous stream through OQS_randombytes_custom_algorithm; key generation and signing have separate streams, so the
 * signing nonce never depends on how much key generation drew. Verification runs at round-to-nearest.
 * Prints one JSON object with hex pk, sk and signature, the RNG bytes drawn, and whether the signature verifies. */
#define _POSIX_C_SOURCE 200809L
#include <fenv.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <oqs/oqs.h>

#pragma STDC FENV_ACCESS ON

static const int MODES[4] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};
static uint8_t *g_stream;
static size_t g_len, g_pos;

static void rng(uint8_t *out, size_t len) {
    if (g_pos + len > g_len) { fprintf(stderr, "stream exhausted\n"); exit(5); }
    memcpy(out, g_stream + g_pos, len); g_pos += len;
}

static void load(const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) exit(6);
    fseek(f, 0, SEEK_END); g_len = (size_t)ftell(f); fseek(f, 0, SEEK_SET);
    free(g_stream); g_stream = malloc(g_len);
    if (fread(g_stream, 1, g_len, f) != g_len) exit(6);
    fclose(f); g_pos = 0;
}

static void hex(const uint8_t *p, size_t n) { for (size_t i = 0; i < n; ++i) printf("%02x", p[i]); }

int main(int argc, char **argv) {
    if (argc != 6) return 2;
    const char *alg = argv[1];
    int km = atoi(argv[2]), sm = atoi(argv[3]);
    if (km < 0 || km > 3 || sm < 0 || sm > 3) return 2;
    OQS_randombytes_custom_algorithm(rng);
    OQS_SIG *sig = OQS_SIG_new(alg);
    if (!sig) { printf("{\"error\":\"no such algorithm\"}\n"); return 3; }
    uint8_t *pk = malloc(sig->length_public_key), *sk = malloc(sig->length_secret_key), *sg = malloc(sig->length_signature);
    size_t sl = 0;
    uint8_t msg[32]; memset(msg, 0x42, sizeof msg);
    load(argv[4]);
    if (fesetround(MODES[km]) != 0) return 4;
    int rc_k = OQS_SIG_keypair(sig, pk, sk);
    fesetround(FE_TONEAREST);
    size_t used_k = g_pos;
    if (rc_k != OQS_SUCCESS) { printf("{\"keypair_rc\":%d}\n", rc_k); return 0; }
    load(argv[5]);
    if (fesetround(MODES[sm]) != 0) return 4;
    int rc_s = OQS_SIG_sign(sig, sg, &sl, msg, sizeof msg, sk);
    int back = fegetround();
    fesetround(FE_TONEAREST);
    size_t used_s = g_pos;
    int ok = rc_s == OQS_SUCCESS && OQS_SIG_verify(sig, msg, sizeof msg, sg, sl, pk) == OQS_SUCCESS;
    printf("{\"keypair_rc\":%d,\"sign_rc\":%d,\"keygen_rng_bytes\":%zu,\"sign_rng_bytes\":%zu,\"verifies_at_nearest\":%d,"
           "\"mode_after_sign_matches_request\":%d,\"sig_len\":%zu,\"pk\":\"", rc_k, rc_s, used_k, used_s, ok, back == MODES[sm], sl);
    hex(pk, sig->length_public_key); printf("\",\"sk\":\""); hex(sk, sig->length_secret_key); printf("\",\"sig\":\""); hex(sg, sl); printf("\"}\n");
    OQS_SIG_free(sig);
    return 0;
}
