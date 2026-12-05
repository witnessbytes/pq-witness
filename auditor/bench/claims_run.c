/* Measured liboqs calls for two checks.

 * `median` times one verify. `loop` times a run of identical verifies.
 * `falcon` signs Falcon-padded-512 messages and asks the library whether
 * a trailing-zero-stripped encoding still verifies.
 *
 * Timings are CLOCK_MONOTONIC around OQS_SIG_verify only.
 * The message is the fixed 32-byte stand-in used by the other harness.
 * It is not a Bitcoin sighash.
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <oqs/oqs.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const uint8_t MSG[32] = {
    0xbd, 0x92, 0x1e, 0x9d, 0xb7, 0x45, 0x15, 0x11, 0x25, 0x11, 0x42, 0x94, 0xa2, 0x06, 0xe4, 0x98,
    0x5f, 0xc2, 0xb4, 0x46, 0xa8, 0xcc, 0xeb, 0x48, 0x6c, 0x56, 0xe1, 0xfe, 0x99, 0x4b, 0xa3, 0x87};

static uint64_t now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(1);
    }
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static void pin_cpu0(void) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(0, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        fprintf(stderr, "sched_setaffinity failed\n");
        exit(1);
    }
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void json_escape(const char *s) {
    for (; *s; s++) {
        if (*s == '"' || *s == '\\') {
            fprintf(stderr, "bad string\n");
            exit(2);
        }
        putchar(*s);
    }
}

static OQS_SIG *open_alg(const char *alg) {
    if (!OQS_SIG_alg_is_enabled(alg)) {
        fprintf(stderr, "not enabled: %s\n", alg);
        exit(3);
    }
    OQS_SIG *sig = OQS_SIG_new(alg);
    if (sig == NULL) {
        fprintf(stderr, "OQS_SIG_new failed\n");
        exit(3);
    }
    return sig;
}

static void cmd_median(const char *alg, int runs) {
    OQS_SIG *sig = open_alg(alg);
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);
    uint64_t *samples = calloc((size_t)runs, sizeof(uint64_t));
    if (!pk || !sk || !signature || !samples) exit(1);
    size_t sig_len = 0;
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) exit(4);
    if (OQS_SIG_sign(sig, signature, &sig_len, MSG, sizeof(MSG), sk) != OQS_SUCCESS) exit(4);
    for (int i = 0; i < 5; i++) {
        if (OQS_SIG_verify(sig, MSG, sizeof(MSG), signature, sig_len, pk) != OQS_SUCCESS) exit(4);
    }
    for (int i = 0; i < runs; i++) {
        uint64_t t0 = now_ns();
        if (OQS_SIG_verify(sig, MSG, sizeof(MSG), signature, sig_len, pk) != OQS_SUCCESS) exit(4);
        samples[i] = now_ns() - t0;
    }
    qsort(samples, (size_t)runs, sizeof(uint64_t), cmp_u64);
    uint64_t median = samples[runs / 2];
    const char *version = OQS_version();
    printf("{\"command\":\"median\",\"oqs_version\":\"");
    json_escape(version);
    printf("\",\"algorithm\":\"");
    json_escape(alg);
    printf("\",\"public_key_bytes\":%zu,\"signature_bytes\":%zu,\"length_signature_registered\":%zu,"
           "\"runs\":%d,\"verify_ns_median\":%" PRIu64 ",\"verify_ns\":[",
           sig->length_public_key, sig_len, sig->length_signature, runs, median);
    for (int i = 0; i < runs; i++) {
        if (i) putchar(',');
        printf("%" PRIu64, samples[i]);
    }
    printf("]}\n");
    OQS_MEM_secure_free(pk, sig->length_public_key);
    OQS_MEM_secure_free(sk, sig->length_secret_key);
    OQS_MEM_secure_free(signature, sig->length_signature);
    free(samples);
    OQS_SIG_free(sig);
}

static void cmd_loop(const char *alg, long count) {
    if (count < 1) exit(2);
    OQS_SIG *sig = open_alg(alg);
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);
    if (!pk || !sk || !signature) exit(1);
    size_t sig_len = 0;
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) exit(4);
    if (OQS_SIG_sign(sig, signature, &sig_len, MSG, sizeof(MSG), sk) != OQS_SUCCESS) exit(4);
    if (OQS_SIG_verify(sig, MSG, sizeof(MSG), signature, sig_len, pk) != OQS_SUCCESS) exit(4);
    uint64_t t0 = now_ns();
    for (long i = 0; i < count; i++) {
        if (OQS_SIG_verify(sig, MSG, sizeof(MSG), signature, sig_len, pk) != OQS_SUCCESS) exit(4);
        if ((i + 1) % 20000 == 0) fprintf(stderr, "verify %ld/%ld\n", i + 1, count);
    }
    uint64_t elapsed = now_ns() - t0;
    printf("{\"command\":\"loop\",\"oqs_version\":\"");
    json_escape(OQS_version());
    printf("\",\"algorithm\":\"");
    json_escape(alg);
    printf("\",\"verifies\":%ld,\"elapsed_ns\":%" PRIu64 ",\"all_verified\":true}\n", count, elapsed);
    OQS_MEM_secure_free(pk, sig->length_public_key);
    OQS_MEM_secure_free(sk, sig->length_secret_key);
    OQS_MEM_secure_free(signature, sig->length_signature);
    OQS_SIG_free(sig);
}

static int verify_ok(OQS_SIG *sig, const uint8_t *msg, size_t msg_len, const uint8_t *signature, size_t sig_len, const uint8_t *pk) {
    return OQS_SIG_verify(sig, msg, msg_len, signature, sig_len, pk) == OQS_SUCCESS;
}

static void cmd_falcon(int n) {
    const char *alg = "Falcon-padded-512";
    OQS_SIG *sig = open_alg(alg);
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature + 1);
    if (!pk || !sk || !signature) exit(1);
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS) exit(4);
    int signed_n = 0;
    int full_accept = 0;
    int had_trailing_zero = 0;
    int strip_all_accept = 0;
    int partial_accept = 0;
    int partial_tried = 0;
    int truncate_accept = 0;
    int append_accept = 0;
    int changed_accept = 0;
    int gate_rejects_stripped_that_raw_accepts = 0;
    int max_trailing = 0;
    size_t registered = sig->length_signature;
    for (int i = 0; i < n; i++) {
        uint8_t msg[32];
        memcpy(msg, MSG, 32);
        msg[0] ^= (uint8_t)(i & 0xff);
        msg[1] ^= (uint8_t)((i >> 8) & 0xff);
        size_t sig_len = 0;
        if (OQS_SIG_sign(sig, signature, &sig_len, msg, sizeof(msg), sk) != OQS_SUCCESS) exit(4);
        signed_n++;
        if (verify_ok(sig, msg, sizeof(msg), signature, sig_len, pk)) full_accept++;
        uint8_t bad[32];
        memcpy(bad, msg, 32);
        bad[31] ^= 0x01;
        if (verify_ok(sig, bad, sizeof(bad), signature, sig_len, pk)) changed_accept++;
        if (sig_len >= 1 && !verify_ok(sig, msg, sizeof(msg), signature, sig_len - 1, pk)) {
            /* counted below */
        } else if (sig_len >= 1) {
            truncate_accept++;
        }
        signature[sig_len] = 0x00;
        if (verify_ok(sig, msg, sizeof(msg), signature, sig_len + 1, pk)) append_accept++;
        size_t end = sig_len;
        while (end > 0 && signature[end - 1] == 0x00) end--;
        int trailing = (int)(sig_len - end);
        if (trailing > max_trailing) max_trailing = trailing;
        if (trailing > 0) {
            had_trailing_zero++;
            int raw = verify_ok(sig, msg, sizeof(msg), signature, end, pk);
            if (raw) strip_all_accept++;
            if (end != registered && raw) gate_rejects_stripped_that_raw_accepts++;
            for (size_t k = 1; k < (size_t)trailing; k++) {
                partial_tried++;
                if (verify_ok(sig, msg, sizeof(msg), signature, sig_len - k, pk)) partial_accept++;
            }
        }
    }
    printf("{\"command\":\"falcon\",\"oqs_version\":\"");
    json_escape(OQS_version());
    printf("\",\"algorithm\":\"Falcon-padded-512\",\"registered_signature_bytes\":%zu,"
           "\"signed\":%d,\"full_width_accept\":%d,\"with_trailing_zero_bytes\":%d,"
           "\"strip_all_trailing_zeros_accept\":%d,\"partial_strip_tried\":%d,\"partial_strip_accept\":%d,"
           "\"truncate_one_accept\":%d,\"append_zero_accept\":%d,\"changed_message_accept\":%d,"
           "\"max_trailing_zero_bytes\":%d,"
           "\"exact_length_gate_would_reject_stripped_raw_accepts\":%d}\n",
           registered, signed_n, full_accept, had_trailing_zero, strip_all_accept, partial_tried, partial_accept,
           truncate_accept, append_accept, changed_accept, max_trailing, gate_rejects_stripped_that_raw_accepts);
    OQS_MEM_secure_free(pk, sig->length_public_key);
    OQS_MEM_secure_free(sk, sig->length_secret_key);
    free(signature);
    OQS_SIG_free(sig);
}

int main(int argc, char **argv) {
    pin_cpu0();
    if (argc == 4 && strcmp(argv[1], "median") == 0) {
        cmd_median(argv[2], atoi(argv[3]));
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "loop") == 0) {
        cmd_loop(argv[2], atol(argv[3]));
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "falcon") == 0) {
        cmd_falcon(atoi(argv[2]));
        return 0;
    }
    fprintf(stderr, "usage: claims_run median ALG RUNS | loop ALG COUNT | falcon N\n");
    return 2;
}
