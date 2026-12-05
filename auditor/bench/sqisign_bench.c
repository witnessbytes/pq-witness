/* Timed SQIsign benchmark against the official reference implementation's NIST API.
 *
 * Built by auditor/bench/additional.py against a pinned checkout of
 * github.com/SQISign/the-sqisign (Apache-2.0), one binary per security level.
 * Prints one JSON object on stdout. Timings are CLOCK_MONOTONIC nanoseconds
 * around each API call; warmup iterations are discarded. The process is
 * pinned to CPU 0 when the OS allows it, as in oqs_bench.c.
 *
 * This file is original to pq-witness.
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <api.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void arr(const char *name, const uint64_t *xs, int n) {
    printf(",\"%s\":[", name);
    for (int i = 0; i < n; i++) printf(i ? ",%" PRIu64 : "%" PRIu64, xs[i]);
    putchar(']');
}

int main(int argc, char **argv) {
    int runs = argc > 1 ? atoi(argv[1]) : 5;
    int warmup = argc > 2 ? atoi(argv[2]) : 1;
    if (runs < 1 || warmup < 0) return 2;
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    int pinned = sched_setaffinity(0, sizeof(set), &set) == 0;

    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char m[32], m2[32 + CRYPTO_BYTES];
    unsigned char sm[CRYPTO_BYTES + 32];
    for (int i = 0; i < 32; i++) m[i] = (unsigned char)i;
    uint64_t *kg = calloc(runs, 8), *sg = calloc(runs, 8), *vf = calloc(runs, 8);
    int tamper_rejected = 0;
    for (int i = 0; i < warmup + runs; i++) {
        unsigned long long smlen = sizeof sm, mlen = sizeof m2;
        uint64_t t0 = now_ns();
        if (crypto_sign_keypair(pk, sk) != 0) { fprintf(stderr, "keypair failed\n"); return 4; }
        uint64_t t1 = now_ns();
        if (crypto_sign(sm, &smlen, m, sizeof m, sk) != 0 || smlen != sizeof sm) { fprintf(stderr, "sign failed\n"); return 4; }
        uint64_t t2 = now_ns();
        if (crypto_sign_open(m2, &mlen, sm, smlen, pk) != 0 || mlen != sizeof m || memcmp(m2, m, sizeof m)) { fprintf(stderr, "verify failed\n"); return 4; }
        uint64_t t3 = now_ns();
        sm[0] ^= 1;
        mlen = sizeof m2;
        if (crypto_sign_open(m2, &mlen, sm, smlen, pk) != 0) tamper_rejected++;
        if (i >= warmup) { kg[i - warmup] = t1 - t0; sg[i - warmup] = t2 - t1; vf[i - warmup] = t3 - t2; }
        fprintf(stderr, "%s %d/%d\n", CRYPTO_ALGNAME, i + 1, warmup + runs);
    }
    printf("{\"algorithm\":\"%s\",\"runs\":%d,\"warmup_discarded\":%d,\"cpu_pinned_to_0\":%s,"
           "\"length_public_key\":%d,\"length_secret_key\":%d,\"length_signature\":%d,\"message_nbytes\":32,"
           "\"tampered_signatures_rejected\":%d,\"tampered_signatures_tried\":%d",
           CRYPTO_ALGNAME, runs, warmup, pinned ? "true" : "false", CRYPTO_PUBLICKEYBYTES, CRYPTO_SECRETKEYBYTES, CRYPTO_BYTES,
           tamper_rejected, warmup + runs);
    arr("keygen_ns", kg, runs);
    arr("sign_ns", sg, runs);
    arr("verify_ns", vf, runs);
    printf("}\n");
    return 0;
}
