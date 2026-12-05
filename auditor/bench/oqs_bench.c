/* Timed liboqs signature benchmark.
 *
 * Prints one JSON object on stdout. Timings are CLOCK_MONOTONIC nanoseconds
 * around the liboqs calls only. Warmup iterations are discarded.
 *
 * This file is original to pq-witness. liboqs itself is MIT;
 * see NOTICE.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <oqs/oqs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t parse_hex(const char *hex, uint8_t *out, size_t cap) {
    size_t n = strlen(hex);
    if (n % 2 != 0 || n / 2 > cap) {
        fprintf(stderr, "message hex has bad length\n");
        exit(2);
    }
    for (size_t i = 0; i < n; i += 2) {
        int hi = hex_nibble(hex[i]);
        int lo = hex_nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            fprintf(stderr, "message hex is not hex\n");
            exit(2);
        }
        out[i / 2] = (uint8_t)((hi << 4) | lo);
    }
    return n / 2;
}

static void json_u64_array(const uint64_t *xs, size_t n) {
    putchar('[');
    for (size_t i = 0; i < n; i++) {
        if (i) putchar(',');
        printf("%" PRIu64, xs[i]);
    }
    putchar(']');
}

static void json_size_array(const size_t *xs, size_t n) {
    putchar('[');
    for (size_t i = 0; i < n; i++) {
        if (i) putchar(',');
        printf("%zu", xs[i]);
    }
    putchar(']');
}

static int pin_cpu0(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0;
}

static void bench_one(const char *alg, int runs, int warmup, const uint8_t *msg, size_t msg_len, int *first) {
    if (!OQS_SIG_alg_is_enabled(alg)) {
        fprintf(stderr, "algorithm not enabled: %s\n", alg);
        exit(3);
    }
    OQS_SIG *sig = OQS_SIG_new(alg);
    if (sig == NULL) {
        fprintf(stderr, "OQS_SIG_new failed for %s\n", alg);
        exit(3);
    }
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);
    uint64_t *kg = calloc((size_t)runs, sizeof(uint64_t));
    uint64_t *sg = calloc((size_t)runs, sizeof(uint64_t));
    uint64_t *vf = calloc((size_t)runs, sizeof(uint64_t));
    size_t *sl = calloc((size_t)runs, sizeof(size_t));
    if (!pk || !sk || !signature || !kg || !sg || !vf || !sl) {
        fprintf(stderr, "out of memory\n");
        exit(1);
    }

    for (int i = 0; i < warmup + runs; i++) {
        uint64_t t0 = now_ns();
        if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) {
            fprintf(stderr, "keypair failed for %s\n", alg);
            exit(4);
        }
        uint64_t t1 = now_ns();
        size_t sig_len = 0;
        if (OQS_SIG_sign(sig, signature, &sig_len, msg, msg_len, sk) != OQS_SUCCESS) {
            fprintf(stderr, "sign failed for %s\n", alg);
            exit(4);
        }
        uint64_t t2 = now_ns();
        if (OQS_SIG_verify(sig, msg, msg_len, signature, sig_len, pk) != OQS_SUCCESS) {
            fprintf(stderr, "verify failed for %s\n", alg);
            exit(4);
        }
        uint64_t t3 = now_ns();
        if (i >= warmup) {
            int j = i - warmup;
            kg[j] = t1 - t0;
            sg[j] = t2 - t1;
            vf[j] = t3 - t2;
            sl[j] = sig_len;
        }
        fprintf(stderr, "%s %d/%d\n", alg, i + 1, warmup + runs);
    }

    if (!*first) putchar(',');
    *first = 0;
    printf("{\"algorithm\":\"");
    /* algorithm ids are a closed set of liboqs names; reject quotes anyway */
    for (const char *p = alg; *p; p++) {
        if (*p == '"' || *p == '\\') {
            fprintf(stderr, "bad alg name\n");
            exit(2);
        }
    }
    printf("%s\",\"runs\":%d,\"warmup_discarded\":%d,", alg, runs, warmup);
    printf("\"length_public_key\":%zu,\"length_secret_key\":%zu,\"length_signature_max\":%zu,",
           sig->length_public_key, sig->length_secret_key, sig->length_signature);
    printf("\"claimed_nist_level\":%u,\"euf_cma\":%s,",
           sig->claimed_nist_level, sig->euf_cma ? "true" : "false");
    printf("\"keygen_ns\":");
    json_u64_array(kg, (size_t)runs);
    printf(",\"sign_ns\":");
    json_u64_array(sg, (size_t)runs);
    printf(",\"verify_ns\":");
    json_u64_array(vf, (size_t)runs);
    printf(",\"signature_bytes\":");
    json_size_array(sl, (size_t)runs);
    printf(",\"all_verified\":true}");

    OQS_MEM_secure_free(pk, sig->length_public_key);
    OQS_MEM_secure_free(sk, sig->length_secret_key);
    OQS_MEM_secure_free(signature, sig->length_signature);
    free(kg);
    free(sg);
    free(vf);
    free(sl);
    OQS_SIG_free(sig);
}

int main(int argc, char **argv) {
    const char *msg_hex = NULL;
    int warmup = 2;
    /* pairs of alg, runs stored in parallel arrays */
    const char *algs[32];
    int runs[32];
    int nalg = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--message-hex") == 0 && i + 1 < argc) {
            msg_hex = argv[++i];
        } else if (strcmp(argv[i], "--warmup") == 0 && i + 1 < argc) {
            warmup = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--alg") == 0 && i + 2 < argc) {
            if (nalg >= 32) {
                fprintf(stderr, "too many algs\n");
                return 2;
            }
            algs[nalg] = argv[++i];
            runs[nalg] = atoi(argv[++i]);
            if (runs[nalg] < 1) {
                fprintf(stderr, "runs must be >= 1\n");
                return 2;
            }
            nalg++;
        } else {
            fprintf(stderr, "unknown arg %s\n", argv[i]);
            return 2;
        }
    }
    if (msg_hex == NULL || nalg == 0) {
        fprintf(stderr, "usage: oqs_bench --message-hex HEX --alg NAME RUNS [--alg NAME RUNS ...] [--warmup N]\n");
        return 2;
    }
    uint8_t msg[128];
    size_t msg_len = parse_hex(msg_hex, msg, sizeof(msg));
    int pinned = pin_cpu0();
    printf("{\"oqs_version\":\"%s\",\"clock\":\"CLOCK_MONOTONIC\",\"cpu_pinned_to_0\":%s,\"message_nbytes\":%zu,\"results\":[",
           OQS_version(), pinned ? "true" : "false", msg_len);
    int first = 1;
    for (int i = 0; i < nalg; i++) {
        bench_one(algs[i], runs[i], warmup, msg, msg_len, &first);
    }
    printf("]}\n");
    return 0;
}
