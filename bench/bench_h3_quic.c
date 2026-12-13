#define _POSIX_C_SOURCE 200809L
#include "http3_qpack.h"
#include "qpack_huffman.h"
#include "quic_wire.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static qpack_header_t mk_hdr(const char *k, const char *v) {
    qpack_header_t h;
    memset(&h, 0, sizeof(h));
    h.name_len = strlen(k);
    h.value_len = strlen(v);
    memcpy(h.name, k, h.name_len + 1u);
    memcpy(h.value, v, h.value_len + 1u);
    return h;
}

int main(void) {
    printf("{\n");

    /* 1. QUIC Varint & Frame Encode/Decode Throughput (M-ops/s) */
    uint8_t buf[256];
    uint64_t val = 0;
    const int V_ITERS = 5000000;
    uint64_t v_samples[4] = {37ULL, 15293ULL, 494878333ULL, 151288809941952652ULL};
    const char *v_names[4] = {"1-byte", "2-byte", "4-byte", "8-byte"};

    printf("  \"quic_varint_mops\": [\n");
    for (int i = 0; i < 4; i++) {
        double t0 = now_sec();
        volatile uint64_t sink = 0;
        for (int k = 0; k < V_ITERS; k++) {
            int n = quic_varint_encode(v_samples[i], buf, sizeof(buf));
            (void)quic_varint_decode(buf, (size_t)n, &val);
            sink += val;
        }
        double mops = (double)V_ITERS / ((now_sec() - t0) * 1e6);
        (void)sink;
        printf("    {\"width\": \"%s\", \"mops_roundtrip\": %.2f}%s\n", v_names[i], mops, (i < 3) ? "," : "");
    }
    printf("  ],\n");

    /* QUIC Frame Encode+Decode Throughput (M-frames/s) */
    const int F_ITERS = 1500000;
    const uint8_t payload64[64] = {0x42};
    quic_frame_t frames[4];
    const char *fnames[4] = {"PING", "ACK+ECN", "CRYPTO(64B)", "STREAM(64B)"};
    memset(frames, 0, sizeof(frames));
    frames[0].type = QUIC_FRAME_PING;
    frames[1].type = QUIC_FRAME_ACK_ECN;
    frames[1].u.ack.largest_acked = 9000; frames[1].u.ack.ack_delay = 15;
    frames[1].u.ack.first_ack_range = 12; frames[1].u.ack.range_count = 1;
    frames[1].u.ack.ranges[0].gap = 2; frames[1].u.ack.ranges[0].ack_range_len = 4;
    frames[1].u.ack.has_ecn = 1; frames[1].u.ack.ect0_count = 500;
    frames[2].type = QUIC_FRAME_CRYPTO;
    frames[2].u.crypto.offset = 1024; frames[2].u.crypto.data = payload64; frames[2].u.crypto.len = 64;
    frames[3].type = QUIC_FRAME_STREAM_BASE;
    frames[3].u.stream.stream_id = 4; frames[3].u.stream.offset = 4096;
    frames[3].u.stream.has_offset = 1; frames[3].u.stream.has_length = 1;
    frames[3].u.stream.data = payload64; frames[3].u.stream.len = 64;

    printf("  \"quic_frame_mfps\": [\n");
    for (int i = 0; i < 4; i++) {
        quic_frame_t rx;
        double t0 = now_sec();
        volatile uint64_t sink = 0;
        for (int k = 0; k < F_ITERS; k++) {
            int n = quic_frame_encode(&frames[i], buf, sizeof(buf));
            (void)quic_frame_decode(buf, (size_t)n, &rx);
            sink += rx.type;
        }
        double mfps = (double)F_ITERS / ((now_sec() - t0) * 1e6);
        (void)sink;
        printf("    {\"frame\": \"%s\", \"mfps_roundtrip\": %.2f}%s\n", fnames[i], mfps, (i < 3) ? "," : "");
    }
    printf("  ],\n");

    /* 2. HTTP/3 QPACK Compression & Throughput across 1,000 Realistic REST/API Requests */
    const int NREQ = 1000;
    const char *methods[4] = {"GET", "GET", "POST", "GET"};
    const char *paths[6] = {
        "/api/v2/catalog/products?limit=25&page=1",
        "/api/v2/users/me/preferences",
        "/api/v2/orders/checkout",
        "/api/v2/inventory/status?region=ap-south-1",
        "/api/v2/search?q=quic+http3+qpack",
        "/api/v2/metrics/health"
    };

    qpack_header_t (*dataset)[10] = malloc(sizeof(qpack_header_t[10]) * (size_t)NREQ);
    size_t raw_http1_total = 0;
    for (int r = 0; r < NREQ; r++) {
        char req_id[48];
        snprintf(req_id, sizeof(req_id), "req-%06d-a9f4", r);
        dataset[r][0] = mk_hdr(":method", methods[r % 4]);
        dataset[r][1] = mk_hdr(":scheme", "https");
        dataset[r][2] = mk_hdr(":authority", "api.cloud-edge.example.com");
        dataset[r][3] = mk_hdr(":path", paths[r % 6]);
        dataset[r][4] = mk_hdr("accept", "application/json");
        dataset[r][5] = mk_hdr("accept-encoding", "gzip, deflate, br");
        dataset[r][6] = mk_hdr("content-type", "application/json");
        dataset[r][7] = mk_hdr("user-agent", "EdgeClient/4.2.1 (Linux; x86_64) HTTP3-QPACK");
        dataset[r][8] = mk_hdr("authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzQyIn0.sig9981");
        dataset[r][9] = mk_hdr("x-request-id", req_id);

        /* Raw HTTP/1.1 wire byte count: "METHOD PATH HTTP/1.1\r\n" + "Name: Value\r\n"... + "\r\n" */
        raw_http1_total += strlen(methods[r % 4]) + 1 + strlen(paths[r % 6]) + 11;
        for (int h = 2; h < 10; h++) {
            raw_http1_total += dataset[r][h].name_len + 2 + dataset[r][h].value_len + 2;
        }
        raw_http1_total += 2;
    }

    qpack_mode_t modes[3] = {QPACK_MODE_STATIC_ONLY, QPACK_MODE_STATIC_HUFFMAN, QPACK_MODE_FULL_DYNAMIC};
    const char *mnames[3] = {"Static-Only", "Static+Huffman", "Static+Dynamic+Huffman"};

    printf("  \"qpack_bench\": {\n");
    printf("    \"requests\": %d, \"raw_http1_bytes\": %zu,\n", NREQ, raw_http1_total);
    printf("    \"modes\": [\n");

    size_t dyn_curve_req[20];
    size_t dyn_curve_bytes[20];
    int curve_pts = 0;

    for (int m = 0; m < 3; m++) {
        qpack_dyn_table_t enc_t, dec_t;
        qpack_dyn_init(&enc_t, 4096u);
        qpack_dyn_init(&dec_t, 4096u);

        uint8_t estream[1024], block[1024];
        qpack_header_t out_h[16];
        size_t total_wire = 0;
        double t_enc = 0.0, t_dec = 0.0;

        for (int r = 0; r < NREQ; r++) {
            size_t ewritten = 0;
            double t0 = now_sec();
            int blen = qpack_encode_headers(
                &enc_t, modes[m], dataset[r], 10u,
                estream, sizeof(estream), &ewritten, block, sizeof(block)
            );
            t_enc += now_sec() - t0;
            total_wire += (size_t)blen + ewritten;

            if (m == 2 && (r == 0 || r == 1 || r == 2 || r == 5 || r == 10 || r == 25 || r == 50 || r == 100 || r == 250 || r == 500 || r == 999)) {
                dyn_curve_req[curve_pts] = (size_t)(r + 1);
                dyn_curve_bytes[curve_pts] = (size_t)blen + ewritten;
                curve_pts++;
            }

            size_t ocnt = 0;
            t0 = now_sec();
            (void)qpack_apply_encoder_stream(&dec_t, estream, ewritten);
            (void)qpack_decode_headers(&dec_t, block, (size_t)blen, out_h, 16u, &ocnt);
            t_dec += now_sec() - t0;
        }

        double ratio_pct = 100.0 * (1.0 - (double)total_wire / (double)raw_http1_total);
        double enc_mbs = ((double)raw_http1_total / (1024.0 * 1024.0)) / t_enc;
        double dec_mbs = ((double)raw_http1_total / (1024.0 * 1024.0)) / t_dec;

        printf("      {\"mode\": \"%s\", \"wire_bytes\": %zu, \"savings_pct\": %.2f, "
               "\"encode_mbs\": %.2f, \"decode_mbs\": %.2f}%s\n",
               mnames[m], total_wire, ratio_pct, enc_mbs, dec_mbs, (m < 2) ? "," : "");
    }
    printf("    ],\n");
    printf("    \"warmup_curve\": [");
    for (int i = 0; i < curve_pts; i++) {
        printf("%s[%zu,%zu]", (i > 0) ? "," : "", dyn_curve_req[i], dyn_curve_bytes[i]);
    }
    printf("]\n  }\n");
    printf("}\n");

    free(dataset);
    return 0;
}
