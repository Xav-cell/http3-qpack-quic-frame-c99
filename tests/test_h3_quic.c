#include "http3_qpack.h"
#include "qpack_huffman.h"
#include "quic_wire.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_passed = 0;

#define RUN_TEST(fn) do { \
    printf("  [TEST] %-50s ", #fn); \
    fflush(stdout); \
    fn(); \
    g_passed++; \
    printf("PASS\n"); \
} while (0)

static qpack_header_t mk_hdr(const char *k, const char *v) {
    qpack_header_t h;
    memset(&h, 0, sizeof(h));
    h.name_len = strlen(k);
    h.value_len = strlen(v);
    memcpy(h.name, k, h.name_len + 1u);
    memcpy(h.value, v, h.value_len + 1u);
    return h;
}

static void test_rfc9000_appendix_a1_varint_vectors(void) {
    uint8_t buf[16];
    uint64_t val = 0;

    /* 1-byte: 37 -> 0x25 */
    assert(quic_varint_encode(37ULL, buf, sizeof(buf)) == 1);
    assert(buf[0] == 0x25u);
    assert(quic_varint_decode(buf, 1u, &val) == 1 && val == 37ULL);

    /* 2-byte: 15293 -> 0x7bbd */
    assert(quic_varint_encode(15293ULL, buf, sizeof(buf)) == 2);
    assert(buf[0] == 0x7Bu && buf[1] == 0xBDu);
    assert(quic_varint_decode(buf, 2u, &val) == 2 && val == 15293ULL);

    /* 4-byte: 494878333 -> 0x9d7f3e7d */
    assert(quic_varint_encode(494878333ULL, buf, sizeof(buf)) == 4);
    assert(buf[0] == 0x9Du && buf[1] == 0x7Fu && buf[2] == 0x3Eu && buf[3] == 0x7Du);
    assert(quic_varint_decode(buf, 4u, &val) == 4 && val == 494878333ULL);

    /* 8-byte: 151288809941952652 -> 0xc2197c5eff14e88c */
    const uint8_t exp8[8] = {0xC2u, 0x19u, 0x7Cu, 0x5Eu, 0xFFu, 0x14u, 0xE8u, 0x8Cu};
    assert(quic_varint_encode(151288809941952652ULL, buf, sizeof(buf)) == 8);
    assert(memcmp(buf, exp8, 8u) == 0);
    assert(quic_varint_decode(buf, 8u, &val) == 8 && val == 151288809941952652ULL);

    /* Non-minimal 2-byte encoding of 37 (RFC 9000 Appendix A.1: 0x4025 -> 37) */
    const uint8_t nonmin[2] = {0x40u, 0x25u};
    assert(quic_varint_decode(nonmin, 2u, &val) == 2 && val == 37ULL);

    /* Out of range (> 2^62 - 1) rejected */
    assert(quic_varint_encode(QUIC_VARINT_MAX + 1ULL, buf, sizeof(buf)) < 0);
}

static void test_quic_headers_and_all_core_frames(void) {
    uint8_t buf[1024];

    /* Long Header (Initial, QUIC v1 = 0x00000001) */
    quic_header_t lh, lh_rx;
    memset(&lh, 0, sizeof(lh));
    lh.form = QUIC_HDR_LONG;
    lh.long_type = QUIC_PKT_INITIAL;
    lh.version = 0x00000001u;
    lh.dcid_len = 8;
    for (uint8_t i = 0; i < 8; i++) lh.dcid[i] = (uint8_t)(0xA0u + i);
    lh.scid_len = 4;
    for (uint8_t i = 0; i < 4; i++) lh.scid[i] = (uint8_t)(0xB0u + i);
    lh.pn_len = 2;
    lh.packet_num = 0x1234u;
    int n = quic_hdr_encode(&lh, buf, sizeof(buf));
    assert(n > 0);
    assert(quic_hdr_decode(buf, (size_t)n, 8u, &lh_rx) == n);
    assert(lh_rx.form == QUIC_HDR_LONG && lh_rx.version == 0x00000001u && lh_rx.packet_num == 0x1234u);
    assert(memcmp(lh_rx.dcid, lh.dcid, 8u) == 0 && memcmp(lh_rx.scid, lh.scid, 4u) == 0);

    /* Short Header (1-RTT) */
    quic_header_t sh, sh_rx;
    memset(&sh, 0, sizeof(sh));
    sh.form = QUIC_HDR_SHORT;
    sh.dcid_len = 8;
    memcpy(sh.dcid, lh.dcid, 8u);
    sh.spin_bit = 1;
    sh.key_phase = 1;
    sh.pn_len = 4;
    sh.packet_num = 0x00112233u;
    n = quic_hdr_encode(&sh, buf, sizeof(buf));
    assert(n == 1 + 8 + 4);
    assert(quic_hdr_decode(buf, (size_t)n, 8u, &sh_rx) == n);
    assert(sh_rx.form == QUIC_HDR_SHORT && sh_rx.spin_bit == 1 && sh_rx.key_phase == 1 && sh_rx.packet_num == 0x00112233u);

    /* Core Frames: PING, ACK+ECN, CRYPTO, STREAM, MAX_DATA, MAX_STREAM_DATA, CONNECTION_CLOSE */
    quic_frame_t f, rx;

    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_PING;
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n == 1 && quic_frame_decode(buf, (size_t)n, &rx) == 1 && rx.type == QUIC_FRAME_PING);

    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_ACK_ECN;
    f.u.ack.largest_acked = 1024;
    f.u.ack.ack_delay = 42;
    f.u.ack.first_ack_range = 10;
    f.u.ack.range_count = 2;
    f.u.ack.ranges[0].gap = 1; f.u.ack.ranges[0].ack_range_len = 5;
    f.u.ack.ranges[1].gap = 3; f.u.ack.ranges[1].ack_range_len = 8;
    f.u.ack.has_ecn = 1;
    f.u.ack.ect0_count = 100; f.u.ack.ect1_count = 2; f.u.ack.ecn_ce_count = 1;
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n > 0 && quic_frame_decode(buf, (size_t)n, &rx) == n);
    assert(rx.u.ack.largest_acked == 1024 && rx.u.ack.range_count == 2 && rx.u.ack.has_ecn == 1 && rx.u.ack.ecn_ce_count == 1);

    const char *tls_ch = "TLS1.3-ClientHello-Mock";
    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_CRYPTO;
    f.u.crypto.offset = 0;
    f.u.crypto.data = (const uint8_t *)tls_ch;
    f.u.crypto.len = strlen(tls_ch);
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n > 0 && quic_frame_decode(buf, (size_t)n, &rx) == n);
    assert(rx.u.crypto.len == strlen(tls_ch) && memcmp(rx.u.crypto.data, tls_ch, rx.u.crypto.len) == 0);

    const char *sdata = "GET /v1/items HTTP/3";
    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_STREAM_BASE;
    f.u.stream.stream_id = 4;
    f.u.stream.offset = 128;
    f.u.stream.has_offset = 1;
    f.u.stream.has_length = 1;
    f.u.stream.fin = 1;
    f.u.stream.data = (const uint8_t *)sdata;
    f.u.stream.len = strlen(sdata);
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n > 0 && quic_frame_decode(buf, (size_t)n, &rx) == n);
    assert(rx.u.stream.stream_id == 4 && rx.u.stream.offset == 128 && rx.u.stream.fin == 1);
    assert(rx.u.stream.len == strlen(sdata) && memcmp(rx.u.stream.data, sdata, rx.u.stream.len) == 0);

    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_MAX_DATA;
    f.u.max_data.max_data = 1048576ULL;
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n > 0 && quic_frame_decode(buf, (size_t)n, &rx) == n && rx.u.max_data.max_data == 1048576ULL);

    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_MAX_STREAM_DATA;
    f.u.max_stream_data.stream_id = 4;
    f.u.max_stream_data.max_stream_data = 262144ULL;
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n > 0 && quic_frame_decode(buf, (size_t)n, &rx) == n && rx.u.max_stream_data.max_stream_data == 262144ULL);

    const char *reason = "idle_timeout";
    memset(&f, 0, sizeof(f));
    f.type = QUIC_FRAME_CONN_CLOSE_TRANS;
    f.u.conn_close.is_app = 0;
    f.u.conn_close.error_code = 0x0A;
    f.u.conn_close.frame_type = QUIC_FRAME_STREAM_BASE;
    f.u.conn_close.reason = (const uint8_t *)reason;
    f.u.conn_close.reason_len = strlen(reason);
    n = quic_frame_encode(&f, buf, sizeof(buf));
    assert(n > 0 && quic_frame_decode(buf, (size_t)n, &rx) == n);
    assert(rx.u.conn_close.error_code == 0x0A && memcmp(rx.u.conn_close.reason, reason, strlen(reason)) == 0);
}

static void test_rfc7541_huffman_vectors_and_padding(void) {
    uint8_t enc[128], dec[128];

    /* RFC 7541 Appendix C.4.1: "www.example.com" */
    const uint8_t exp1[12] = {0xf1,0xe3,0xc2,0xe5,0xf2,0x3a,0x6b,0xa0,0xab,0x90,0xf4,0xff};
    int n = qpack_huffman_encode((const uint8_t *)"www.example.com", 15u, enc, sizeof(enc));
    assert(n == 12 && memcmp(enc, exp1, 12u) == 0);
    int dn = qpack_huffman_decode(enc, 12u, dec, sizeof(dec));
    assert(dn == 15 && memcmp(dec, "www.example.com", 15u) == 0);

    /* RFC 7541 Appendix C.4.2: "no-cache" */
    const uint8_t exp2[6] = {0xa8,0xeb,0x10,0x64,0x9c,0xbf};
    n = qpack_huffman_encode((const uint8_t *)"no-cache", 8u, enc, sizeof(enc));
    assert(n == 6 && memcmp(enc, exp2, 6u) == 0);
    dn = qpack_huffman_decode(enc, 6u, dec, sizeof(dec));
    assert(dn == 8 && memcmp(dec, "no-cache", 8u) == 0);

    /* RFC 7541 Appendix C.4.3: "custom-key" */
    const uint8_t exp3[8] = {0x25,0xa8,0x49,0xe9,0x5b,0xa9,0x7d,0x7f};
    n = qpack_huffman_encode((const uint8_t *)"custom-key", 10u, enc, sizeof(enc));
    assert(n == 8 && memcmp(enc, exp3, 8u) == 0);

    /* Invalid non-1 EOS padding must be rejected */
    uint8_t bad_pad[6] = {0xa8,0xeb,0x10,0x64,0x9c,0xbe};
    assert(qpack_huffman_decode(bad_pad, 6u, dec, sizeof(dec)) < 0);

    /* Overlong 8-bit EOS padding (0xFF) must be rejected */
    uint8_t overlong_eos[1] = {0xFFu};
    assert(qpack_huffman_decode(overlong_eos, 1u, dec, sizeof(dec)) < 0);
}

static void test_http3_frames_and_qpack_dynamic_roundtrip(void) {
    /* HTTP/3 SETTINGS frame round-trip */
    h3_setting_t tx_set[2] = {{0x01ULL, 4096ULL}, {0x07ULL, 100ULL}};
    uint8_t wire[2048];
    int n = h3_settings_encode(tx_set, 2u, wire, sizeof(wire));
    assert(n > 0);
    uint64_t ftype = 0;
    const uint8_t *fpay = NULL;
    size_t flen = 0;
    assert(h3_frame_decode_raw(wire, (size_t)n, &ftype, &fpay, &flen) == n);
    assert(ftype == H3_FRAME_SETTINGS);
    h3_setting_t rx_set[4];
    size_t rx_cnt = 0;
    assert(h3_settings_decode(fpay, flen, rx_set, 4u, &rx_cnt) == 0);
    assert(rx_cnt == 2u && rx_set[0].value == 4096ULL && rx_set[1].value == 100ULL);

    /* QPACK Static + Dynamic Ring Table + Huffman round-trip with FIFO eviction */
    qpack_dyn_table_t enc_tbl, dec_tbl;
    qpack_dyn_init(&enc_tbl, 512u); /* Small capacity to force FIFO eviction */
    qpack_dyn_init(&dec_tbl, 512u);

    for (int req = 0; req < 20; req++) {
        char path[64], req_id[64];
        snprintf(path, sizeof(path), "/api/v2/orders/%d", req % 4);
        snprintf(req_id, sizeof(req_id), "trace-%04d-abcde", req);
        qpack_header_t hdrs[7] = {
            mk_hdr(":method", "GET"),
            mk_hdr(":scheme", "https"),
            mk_hdr(":authority", "api.example.com"),
            mk_hdr(":path", path),
            mk_hdr("accept", "application/json"),
            mk_hdr("authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig"),
            mk_hdr("x-request-id", req_id)
        };
        uint8_t estream[1024], block[1024], h3frame[2048];
        size_t ewritten = 0;
        int blen = qpack_encode_headers(
            &enc_tbl, QPACK_MODE_FULL_DYNAMIC, hdrs, 7u,
            estream, sizeof(estream), &ewritten, block, sizeof(block)
        );
        assert(blen > 0);

        /* Wrap QPACK block in RFC 9114 HTTP/3 HEADERS frame */
        int h3n = h3_frame_encode_raw(H3_FRAME_HEADERS, block, (size_t)blen, h3frame, sizeof(h3frame));
        assert(h3n > 0);
        assert(h3_frame_decode_raw(h3frame, (size_t)h3n, &ftype, &fpay, &flen) == h3n);
        assert(ftype == H3_FRAME_HEADERS && flen == (size_t)blen);

        assert(qpack_apply_encoder_stream(&dec_tbl, estream, ewritten) == 0);
        qpack_header_t out[16];
        size_t ocnt = 0;
        assert(qpack_decode_headers(&dec_tbl, fpay, flen, out, 16u, &ocnt) == 0);
        assert(ocnt == 7u);
        for (size_t i = 0; i < 7u; i++) {
            assert(out[i].name_len == hdrs[i].name_len && memcmp(out[i].name, hdrs[i].name, hdrs[i].name_len) == 0);
            assert(out[i].value_len == hdrs[i].value_len && memcmp(out[i].value, hdrs[i].value, hdrs[i].value_len) == 0);
        }
    }
    assert(enc_tbl.evictions > 0 && dec_tbl.evictions == enc_tbl.evictions);
}

static void test_5000_case_adversarial_fuzzer(void) {
    uint32_t rng = 0xF0221503u;
    qpack_dyn_table_t tbl;
    qpack_dyn_init(&tbl, 1024u);
    qpack_header_t out_hdrs[16];
    uint8_t dec_buf[256];

    for (int i = 0; i < 5000; i++) {
        uint8_t fuzz[64];
        rng = rng * 1664525u + 1013904223u;
        size_t flen = (size_t)(rng % 64u);
        for (size_t b = 0; b < flen; b++) {
            rng = rng * 1664525u + 1013904223u;
            fuzz[b] = (uint8_t)(rng >> 24);
        }

        /* Must never crash or trigger UB across all 5 decoders */
        uint64_t v = 0;
        (void)quic_varint_decode(fuzz, flen, &v);

        quic_header_t hdr;
        (void)quic_hdr_decode(fuzz, flen, 8u, &hdr);

        quic_frame_t frm;
        (void)quic_frame_decode(fuzz, flen, &frm);

        (void)qpack_huffman_decode(fuzz, flen, dec_buf, sizeof(dec_buf));

        size_t ocnt = 0;
        (void)qpack_decode_headers(&tbl, fuzz, flen, out_hdrs, 16u, &ocnt);
    }

    /* Targeted out-of-range QPACK static index (index 105 > 98) must return -1 */
    uint8_t bad_static[4] = {0x00u, 0x00u, 0xFFu, 0x2Au};
    size_t ocnt = 0;
    assert(qpack_decode_headers(&tbl, bad_static, sizeof(bad_static), out_hdrs, 16u, &ocnt) < 0);
}

int main(void) {
    printf("=== http3-qpack-quic-frame-c99 Test Suite ===\n");
    RUN_TEST(test_rfc9000_appendix_a1_varint_vectors);
    RUN_TEST(test_quic_headers_and_all_core_frames);
    RUN_TEST(test_rfc7541_huffman_vectors_and_padding);
    RUN_TEST(test_http3_frames_and_qpack_dynamic_roundtrip);
    RUN_TEST(test_5000_case_adversarial_fuzzer);
    printf("=== ALL %d/5 TESTS PASSED ===\n", g_passed);
    return 0;
}
