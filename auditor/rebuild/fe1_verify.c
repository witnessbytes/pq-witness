/* FE-1 (SIT-BIP-0304) verifier written from the normative text FE-1.1/FE-1.2 V1-V5, plus a stock Falcon-512
 * verifier built from the same primitives, so the two are timed with the same NTT, Keccak and SHA-256 code.
 * liboqs OQS_SIG_verify is timed on the same samples as a reference. No sitoshi code is used.
 *
 * Input (stdin), one sample per line: K_E(hex) pk(hex) msg(hex) sig(hex) op(hex)
 * Usage: fe1_verify ROUNDS   -> JSON on stdout
 * Copyright: this repository. */
#include <oqs/oqs.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define Q 12289
#define N 512
#define MAXS 4096

/* ---------------- Keccak-f[1600] and SHAKE256 ---------------- */
static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};
static const int ROTC[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const int PILN[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};
#define ROTL(x, y) (((x) << (y)) | ((x) >> (64 - (y))))
static void keccakf(uint64_t st[25]) {
    for (int r = 0; r < 24; r++) {
        uint64_t bc[5], t;
        for (int i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; i++) {
            t = bc[(i + 4) % 5] ^ ROTL(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        t = st[1];
        for (int i = 0; i < 24; i++) {
            int j = PILN[i];
            uint64_t tmp = st[j];
            st[j] = ROTL(t, ROTC[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; i++) bc[i] = st[j + i];
            for (int i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= RC[r];
    }
}
typedef struct { uint64_t s[25]; size_t pos; } shake;
static void shake_absorb_all(shake *k, const uint8_t *a, size_t alen, const uint8_t *b, size_t blen) {
    memset(k, 0, sizeof *k);
    uint8_t *st = (uint8_t *)k->s; /* little-endian host assumed (x86_64) */
    size_t p = 0;
    for (size_t i = 0; i < alen + blen; i++) {
        st[p++] ^= i < alen ? a[i] : b[i - alen];
        if (p == 136) { keccakf(k->s); p = 0; }
    }
    st[p] ^= 0x1F;
    st[135] ^= 0x80;
    keccakf(k->s);
    k->pos = 0;
}
static void shake_squeeze(shake *k, uint8_t *out, size_t n) {
    uint8_t *st = (uint8_t *)k->s;
    for (size_t i = 0; i < n; i++) {
        if (k->pos == 136) { keccakf(k->s); k->pos = 0; }
        out[i] = st[k->pos++];
    }
}

/* ---------------- SHA-256 ---------------- */
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
#define R32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static void sha256_block(uint32_t h[8], const uint8_t *p) {
    uint32_t w[64], a, b, c, d, e, f, g, hh;
    for (int i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = R32(w[i - 15], 7) ^ R32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = R32(w[i - 2], 17) ^ R32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4]; f = h[5]; g = h[6]; hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = hh + (R32(e, 6) ^ R32(e, 11) ^ R32(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        uint32_t t2 = (R32(a, 2) ^ R32(a, 13) ^ R32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}
static void sha256(const uint8_t *m, size_t n, uint8_t out[32]) {
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    uint8_t blk[64];
    size_t i = 0;
    for (; i + 64 <= n; i += 64) sha256_block(h, m + i);
    size_t r = n - i;
    memset(blk, 0, 64);
    memcpy(blk, m + i, r);
    blk[r] = 0x80;
    if (r >= 56) { sha256_block(h, blk); memset(blk, 0, 64); }
    uint64_t bits = (uint64_t)n * 8;
    for (int k = 0; k < 8; k++) blk[63 - k] = (uint8_t)(bits >> (8 * k));
    sha256_block(h, blk);
    for (int k = 0; k < 8; k++) { out[4 * k] = h[k] >> 24; out[4 * k + 1] = h[k] >> 16; out[4 * k + 2] = h[k] >> 8; out[4 * k + 3] = h[k]; }
}

/* ---------------- arithmetic mod q, evaluations at psi^(2j+1) ---------------- */
static uint32_t PSI_POW[N], PSI_INV_POW[N], W_POW[N / 2], WI_POW[N / 2], N_INV;
static int REV[N];
static uint32_t mpow(uint32_t b, uint32_t e) {
    uint64_t r = 1, x = b % Q;
    while (e) { if (e & 1) r = r * x % Q; x = x * x % Q; e >>= 1; }
    return (uint32_t)r;
}
static uint32_t PSI;
static void init_tables(void) {
    for (uint32_t x = 2; x < Q; x++) if (mpow(x, N) == Q - 1) { PSI = x; break; }
    uint32_t pinv = mpow(PSI, Q - 2), w = (uint32_t)((uint64_t)PSI * PSI % Q), wi = mpow(w, Q - 2);
    for (int i = 0; i < N; i++) { PSI_POW[i] = mpow(PSI, i); PSI_INV_POW[i] = mpow(pinv, i); }
    for (int i = 0; i < N / 2; i++) { W_POW[i] = mpow(w, i); WI_POW[i] = mpow(wi, i); }
    N_INV = mpow(N, Q - 2);
    for (int i = 0; i < N; i++) { int r = 0; for (int b = 0; b < 9; b++) if (i >> b & 1) r |= 1 << (8 - b); REV[i] = r; }
}
/* out[j] = a(psi^(2j+1)), natural order j = 0..511. a given as residues in [0, q). */
static void eval_fwd(const uint32_t *a, uint32_t *out) {
    for (int i = 0; i < N; i++) out[REV[i]] = (uint32_t)((uint64_t)a[i] * PSI_POW[i] % Q);
    for (int len = 2; len <= N; len <<= 1) {
        int step = N / len;
        for (int s = 0; s < N; s += len)
            for (int k = 0; k < len / 2; k++) {
                uint32_t u = out[s + k], v = (uint32_t)((uint64_t)out[s + k + len / 2] * W_POW[k * step] % Q);
                out[s + k] = u + v >= Q ? u + v - Q : u + v;
                out[s + k + len / 2] = u >= v ? u - v : u + Q - v;
            }
    }
}
static void eval_inv(const uint32_t *A, uint32_t *a) {
    uint32_t t[N];
    for (int i = 0; i < N; i++) t[REV[i]] = A[i];
    for (int len = 2; len <= N; len <<= 1) {
        int step = N / len;
        for (int s = 0; s < N; s += len)
            for (int k = 0; k < len / 2; k++) {
                uint32_t u = t[s + k], v = (uint32_t)((uint64_t)t[s + k + len / 2] * WI_POW[k * step] % Q);
                t[s + k] = u + v >= Q ? u + v - Q : u + v;
                t[s + k + len / 2] = u >= v ? u - v : u + Q - v;
            }
    }
    for (int i = 0; i < N; i++) a[i] = (uint32_t)((uint64_t)t[i] * N_INV % Q * PSI_INV_POW[i] % Q);
}

/* ---------------- encodings ---------------- */
/* Canonical sign / low-7 / unary decoding (Falcon compressed format), with a bit accumulator as in Falcon's
 * comp_decode. Returns bytes consumed or -1. */
static int decode_signed(const uint8_t *d, size_t len, int32_t *v, int bound) {
    uint32_t acc = 0;
    int acc_len = 0;
    size_t u = 0;
    for (int i = 0; i < N; i++) {
        if (u >= len) return -1;
        acc = (acc << 8) | d[u++];
        uint32_t b = acc >> acc_len;
        int sign = (b >> 7) & 1;
        uint32_t mag = b & 127;
        for (;;) {
            if (acc_len == 0) {
                if (u >= len) return -1;
                acc = (acc << 8) | d[u++];
                acc_len = 8;
            }
            acc_len--;
            if ((acc >> acc_len) & 1) break;
            mag += 128;
            if (mag > (uint32_t)bound) return -1;
        }
        if (sign && mag == 0) return -1;
        v[i] = sign ? -(int32_t)mag : (int32_t)mag;
    }
    if (acc & ((1u << acc_len) - 1)) return -1;
    return (int)u;
}
static void hash_to_point(const uint8_t *salt40, const uint8_t *msg, size_t mlen, uint32_t *c) {
    shake k;
    shake_absorb_all(&k, salt40, 40, msg, mlen);
    int n = 0;
    uint8_t b[2];
    while (n < N) {
        shake_squeeze(&k, b, 2);
        uint32_t w = (uint32_t)b[0] << 8 | b[1];
        if (w < 5 * Q) c[n++] = w % Q;
    }
}
static uint32_t res(int32_t x) { int32_t r = x % Q; return (uint32_t)(r < 0 ? r + Q : r); }

/* ---------------- the two verifiers ---------------- */
static int stock_verify(const uint8_t *pk, const uint8_t *msg, size_t mlen, const uint8_t *sig) {
    if (sig[0] != 0x39 || pk[0] != 0x09) return 0;
    uint32_t h[N], H[N], S2[N], T[N], t[N], c[N];
    int32_t s2[N];
    uint64_t acc = 0;
    int bitpos = 0;
    uint32_t hacc = 0;
    int hlen = 0;
    for (int i = 0; i < N; i++) {
        while (hlen < 14) { hacc = (hacc << 8) | pk[1 + bitpos++]; hlen += 8; }
        hlen -= 14;
        uint32_t v = (hacc >> hlen) & 0x3FFF;
        if (v >= Q) return 0;
        h[i] = v;
    }
    if (decode_signed(sig + 41, 625, s2, 2047) < 0) return 0;
    hash_to_point(sig + 1, msg, mlen, c);
    eval_fwd(h, H);
    for (int i = 0; i < N; i++) t[i] = res(s2[i]);
    eval_fwd(t, S2);
    for (int i = 0; i < N; i++) T[i] = (uint32_t)((uint64_t)S2[i] * H[i] % Q);
    eval_inv(T, t);
    for (int i = 0; i < N; i++) {
        int32_t s1 = (int32_t)c[i] - (int32_t)t[i];
        s1 = ((s1 % Q) + Q) % Q;
        if (s1 > Q / 2) s1 -= Q;
        acc += (uint64_t)((int64_t)s1 * s1) + (uint64_t)((int64_t)s2[i] * s2[i]);
    }
    return acc <= 34034726;
}
static int fe1_verify(const uint8_t *KE, const uint8_t *msg, size_t mlen, const uint8_t *sig, const uint8_t *op, size_t oplen) {
    int32_t s1[N], s2[N];
    uint32_t c[N], t[N], S2[N], D[N], E[N], pre[N];
    if (sig[0] != 0x39) return 0;                                         /* V1 */
    if (decode_signed(sig + 41, 625, s2, 2047) < 0) return 0;
    if (oplen < 1 || op[0] != 0xd1) return 0;                             /* V2 */
    int n1 = decode_signed(op + 1, oplen - 1, s1, Q / 2);
    if (n1 < 0) return 0;
    uint64_t acc = 0;                                                     /* V3 */
    for (int i = 0; i < N; i++) acc += (uint64_t)((int64_t)s1[i] * s1[i]) + (uint64_t)((int64_t)s2[i] * s2[i]);
    if (acc > 34034726) return 0;
    hash_to_point(sig + 1, msg, mlen, c);                                 /* V4 */
    for (int i = 0; i < N; i++) t[i] = res(s2[i]);
    eval_fwd(t, S2);
    for (int i = 0; i < N; i++) t[i] = res((int32_t)c[i] - s1[i]);
    eval_fwd(t, D);
    uint32_t run = 1;                                                     /* batch inversion over nonzero slots */
    for (int j = 0; j < N; j++) { pre[j] = run; if (S2[j]) run = (uint32_t)((uint64_t)run * S2[j] % Q); }
    uint32_t inv = mpow(run, Q - 2);
    const uint8_t *tail = op + 1 + n1;
    size_t tail_len = oplen - 1 - (size_t)n1, used = 0;
    for (int j = N - 1; j >= 0; j--) {
        if (S2[j]) {
            uint32_t inv_j = (uint32_t)((uint64_t)inv * pre[j] % Q);
            inv = (uint32_t)((uint64_t)inv * S2[j] % Q);
            E[j] = (uint32_t)((uint64_t)D[j] * inv_j % Q);
        }
    }
    for (int j = 0; j < N; j++) {
        if (!S2[j]) {
            if (D[j] != 0 || used + 2 > tail_len) return 0;
            uint32_t v = (uint32_t)tail[used] << 8 | tail[used + 1];
            used += 2;
            if (v >= Q) return 0;
            E[j] = v;
        }
    }
    if (used != tail_len) return 0;
    uint8_t buf[1 + 896], dig[32];                                        /* V5 */
    buf[0] = 0xe1;
    uint32_t pacc = 0;
    int plen = 0;
    size_t bp = 1;
    for (int j = 0; j < N; j++) {
        pacc = (pacc << 14) | E[j];
        plen += 14;
        while (plen >= 8) { plen -= 8; buf[bp++] = (uint8_t)(pacc >> plen); }
    }
    sha256(buf, sizeof buf, dig);
    return memcmp(dig, KE, 32) == 0;
}

/* ---------------- driver ---------------- */
typedef struct { uint8_t ke[32], pk[897], msg[64], sig[666], op[1200]; size_t mlen, oplen; } sample;
static size_t unhex(const char *s, uint8_t *out, size_t max) {
    size_t n = 0;
    while (s[0] && s[1] && s[0] != ' ' && s[0] != '\n' && n < max) { unsigned v; sscanf(s, "%2x", &v); out[n++] = (uint8_t)v; s += 2; }
    return n;
}
static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000000000ULL + t.tv_nsec; }
static int cmp64(const void *a, const void *b) { uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b; return x < y ? -1 : x > y; }
static double median(uint64_t *v, size_t n) { qsort(v, n, sizeof *v, cmp64); return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0; }

int main(int argc, char **argv) {
    int rounds = argc > 1 ? atoi(argv[1]) : 5;
    init_tables();
    static sample S[MAXS];
    static char line[16384];
    size_t ns = 0;
    while (ns < MAXS && fgets(line, sizeof line, stdin)) {
        char *p = line;
        sample *s = &S[ns];
        size_t k;
        if (unhex(p, s->ke, 32) != 32) continue;
        p = strchr(p, ' ') + 1; k = unhex(p, s->pk, 897); if (k != 897) continue;
        p = strchr(p, ' ') + 1; s->mlen = unhex(p, s->msg, 64);
        p = strchr(p, ' ') + 1; if (unhex(p, s->sig, 666) != 666) continue;
        p = strchr(p, ' ') + 1; s->oplen = unhex(p, s->op, 1200);
        ns++;
    }
    OQS_SIG *alg = OQS_SIG_new("Falcon-padded-512");
    if (!alg) return 2;
    /* correctness: every honest sample, plus tamper controls */
    size_t fe_ok = 0, stock_ok = 0, oqs_ok = 0, flip_rej = 0, ke_rej = 0, msg_rej = 0, cross_rej = 0;
    for (size_t i = 0; i < ns; i++) {
        sample *s = &S[i];
        fe_ok += fe1_verify(s->ke, s->msg, s->mlen, s->sig, s->op, s->oplen);
        stock_ok += stock_verify(s->pk, s->msg, s->mlen, s->sig);
        oqs_ok += OQS_SIG_verify(alg, s->msg, s->mlen, s->sig, 666, s->pk) == OQS_SUCCESS;
        uint8_t op2[1200], ke2[32], m2[64];
        memcpy(op2, s->op, s->oplen); op2[1 + (i * 37) % (s->oplen - 1)] ^= (uint8_t)(1 << (i % 8));
        flip_rej += !fe1_verify(s->ke, s->msg, s->mlen, s->sig, op2, s->oplen);
        memcpy(ke2, s->ke, 32); ke2[i % 32] ^= 1;
        ke_rej += !fe1_verify(ke2, s->msg, s->mlen, s->sig, s->op, s->oplen);
        memcpy(m2, s->msg, s->mlen); m2[0] ^= 1;
        msg_rej += !fe1_verify(s->ke, m2, s->mlen, s->sig, s->op, s->oplen);
        sample *o = &S[(i + 1) % ns];
        cross_rej += !fe1_verify(s->ke, o->msg, o->mlen, o->sig, o->op, o->oplen);
    }
    /* timing: interleaved per sample, per round */
    size_t T = ns * (size_t)rounds;
    uint64_t *tf = malloc(T * 8), *ts = malloc(T * 8), *to = malloc(T * 8);
    volatile int sink = 0;
    for (int r = 0; r < rounds; r++)
        for (size_t i = 0; i < ns; i++) {
            sample *s = &S[i];
            size_t k = (size_t)r * ns + i;
            uint64_t t0 = now_ns(); sink += fe1_verify(s->ke, s->msg, s->mlen, s->sig, s->op, s->oplen);
            uint64_t t1 = now_ns(); sink += stock_verify(s->pk, s->msg, s->mlen, s->sig);
            uint64_t t2 = now_ns(); sink += OQS_SIG_verify(alg, s->msg, s->mlen, s->sig, 666, s->pk) == OQS_SUCCESS;
            uint64_t t3 = now_ns();
            tf[k] = t1 - t0; ts[k] = t2 - t1; to[k] = t3 - t2;
        }
    /* per-sample paired ratio (median over rounds of fe1/stock for each sample) */
    double max_ratio = 0;
    for (size_t i = 0; i < ns; i++) {
        double rr[64]; int m = rounds < 64 ? rounds : 64;
        for (int r = 0; r < m; r++) rr[r] = (double)tf[(size_t)r * ns + i] / (double)ts[(size_t)r * ns + i];
        for (int a = 0; a < m; a++) for (int b = a + 1; b < m; b++) if (rr[b] < rr[a]) { double x = rr[a]; rr[a] = rr[b]; rr[b] = x; }
        double med = m % 2 ? rr[m / 2] : (rr[m / 2 - 1] + rr[m / 2]) / 2;
        if (med > max_ratio) max_ratio = med;
    }
    double mf = median(tf, T), ms = median(ts, T), mo = median(to, T);
    printf("{\"samples\": %zu, \"rounds\": %d, \"fe1_accepts\": %zu, \"own_stock_accepts\": %zu, \"liboqs_accepts\": %zu, "
           "\"operand_bit_flip_rejected\": %zu, \"wrong_commitment_rejected\": %zu, \"changed_message_rejected\": %zu, \"cross_sample_rejected\": %zu, "
           "\"median_ns\": {\"fe1\": %.1f, \"own_stock\": %.1f, \"liboqs_stock\": %.1f}, \"max_per_sample_median_ratio_fe1_over_own_stock\": %.4f, \"sink\": %d}\n",
           ns, rounds, fe_ok, stock_ok, oqs_ok, flip_rej, ke_rej, msg_rej, cross_rej, mf, ms, mo, max_ratio, sink > 0);
    OQS_SIG_free(alg);
    return 0;
}
