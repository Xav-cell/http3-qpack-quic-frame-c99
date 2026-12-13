#include "quic_wire.h"

#include <string.h>

size_t quic_varint_len(uint64_t v) {
    if (v <= 63ULL) return 1u;
    if (v <= 16383ULL) return 2u;
    if (v <= 1073741823ULL) return 4u;
    if (v <= QUIC_VARINT_MAX) return 8u;
    return 0u;
}

int quic_varint_encode(uint64_t v, uint8_t *out, size_t cap) {
    if (v <= 63ULL) {
        if (cap < 1u) return -1;
        out[0] = (uint8_t)v;
        return 1;
    }
    if (v <= 16383ULL) {
        if (cap < 2u) return -1;
        out[0] = (uint8_t)(0x40u | ((v >> 8) & 0x3Fu));
        out[1] = (uint8_t)(v & 0xFFu);
        return 2;
    }
    if (v <= 1073741823ULL) {
        if (cap < 4u) return -1;
        out[0] = (uint8_t)(0x80u | ((v >> 24) & 0x3Fu));
        out[1] = (uint8_t)((v >> 16) & 0xFFu);
        out[2] = (uint8_t)((v >> 8) & 0xFFu);
        out[3] = (uint8_t)(v & 0xFFu);
        return 4;
    }
    if (v <= QUIC_VARINT_MAX) {
        if (cap < 8u) return -1;
        out[0] = (uint8_t)(0xC0u | ((v >> 56) & 0x3Fu));
        out[1] = (uint8_t)((v >> 48) & 0xFFu);
        out[2] = (uint8_t)((v >> 40) & 0xFFu);
        out[3] = (uint8_t)((v >> 32) & 0xFFu);
        out[4] = (uint8_t)((v >> 24) & 0xFFu);
        out[5] = (uint8_t)((v >> 16) & 0xFFu);
        out[6] = (uint8_t)((v >> 8) & 0xFFu);
        out[7] = (uint8_t)(v & 0xFFu);
        return 8;
    }
    return -1;
}

int quic_varint_decode(const uint8_t *in, size_t len, uint64_t *out_val) {
    if (len < 1u) return -1;
    uint8_t prefix = (uint8_t)(in[0] >> 6);
    size_t n = (size_t)1u << prefix;
    if (len < n) return -1;

    uint64_t v = (uint64_t)(in[0] & 0x3Fu);
    for (size_t i = 1u; i < n; i++) {
        v = (v << 8) | (uint64_t)in[i];
    }
    *out_val = v;
    return (int)n;
}

int quic_hdr_encode(const quic_header_t *hdr, uint8_t *out, size_t cap) {
    if (hdr->dcid_len > QUIC_MAX_CID_LEN || hdr->scid_len > QUIC_MAX_CID_LEN) return -1;
    if (hdr->pn_len < 1u || hdr->pn_len > 4u) return -1;
    size_t pos = 0;

    if (hdr->form == QUIC_HDR_LONG) {
        size_t need = 1u + 4u + 1u + hdr->dcid_len + 1u + hdr->scid_len + hdr->pn_len;
        if (cap < need) return -1;
        out[pos++] = (uint8_t)(0xC0u | (((uint8_t)hdr->long_type & 0x03u) << 4) | ((hdr->pn_len - 1u) & 0x03u));
        out[pos++] = (uint8_t)((hdr->version >> 24) & 0xFFu);
        out[pos++] = (uint8_t)((hdr->version >> 16) & 0xFFu);
        out[pos++] = (uint8_t)((hdr->version >> 8) & 0xFFu);
        out[pos++] = (uint8_t)(hdr->version & 0xFFu);
        out[pos++] = hdr->dcid_len;
        if (hdr->dcid_len) { memcpy(out + pos, hdr->dcid, hdr->dcid_len); pos += hdr->dcid_len; }
        out[pos++] = hdr->scid_len;
        if (hdr->scid_len) { memcpy(out + pos, hdr->scid, hdr->scid_len); pos += hdr->scid_len; }
    } else {
        size_t need = 1u + hdr->dcid_len + hdr->pn_len;
        if (cap < need) return -1;
        out[pos++] = (uint8_t)(0x40u | ((hdr->spin_bit ? 1u : 0u) << 5) |
                               ((hdr->key_phase ? 1u : 0u) << 2) | ((hdr->pn_len - 1u) & 0x03u));
        if (hdr->dcid_len) { memcpy(out + pos, hdr->dcid, hdr->dcid_len); pos += hdr->dcid_len; }
    }

    for (int s = (int)hdr->pn_len - 1; s >= 0; s--) {
        out[pos++] = (uint8_t)((hdr->packet_num >> (s * 8)) & 0xFFu);
    }
    return (int)pos;
}

int quic_hdr_decode(const uint8_t *in, size_t len, uint8_t short_dcid_len, quic_header_t *out) {
    if (len < 2u) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t first = in[0];
    if ((first & 0x40u) == 0u) return -1; /* RFC 9000 Fixed Bit MUST be 1 */

    size_t pos = 1u;
    if (first & 0x80u) {
        out->form = QUIC_HDR_LONG;
        out->long_type = (quic_long_pkt_type_t)((first >> 4) & 0x03u);
        out->pn_len = (uint8_t)((first & 0x03u) + 1u);
        if (pos + 6u > len) return -1;
        out->version = ((uint32_t)in[pos] << 24) | ((uint32_t)in[pos + 1] << 16) |
                       ((uint32_t)in[pos + 2] << 8) | (uint32_t)in[pos + 3];
        pos += 4u;
        out->dcid_len = in[pos++];
        if (out->dcid_len > QUIC_MAX_CID_LEN || pos + out->dcid_len + 1u > len) return -1;
        if (out->dcid_len) { memcpy(out->dcid, in + pos, out->dcid_len); pos += out->dcid_len; }
        out->scid_len = in[pos++];
        if (out->scid_len > QUIC_MAX_CID_LEN || pos + out->scid_len + out->pn_len > len) return -1;
        if (out->scid_len) { memcpy(out->scid, in + pos, out->scid_len); pos += out->scid_len; }
    } else {
        out->form = QUIC_HDR_SHORT;
        out->spin_bit = (uint8_t)((first >> 5) & 0x01u);
        out->key_phase = (uint8_t)((first >> 2) & 0x01u);
        out->pn_len = (uint8_t)((first & 0x03u) + 1u);
        if (short_dcid_len > QUIC_MAX_CID_LEN || pos + short_dcid_len + out->pn_len > len) return -1;
        out->dcid_len = short_dcid_len;
        if (short_dcid_len) { memcpy(out->dcid, in + pos, short_dcid_len); pos += short_dcid_len; }
    }

    uint32_t pn = 0;
    for (uint8_t i = 0; i < out->pn_len; i++) {
        pn = (pn << 8) | (uint32_t)in[pos++];
    }
    out->packet_num = pn;
    return (int)pos;
}

#define PUT_VI(val) do { \
    int _n = quic_varint_encode((val), out + pos, cap - pos); \
    if (_n < 0) return -1; \
    pos += (size_t)_n; \
} while (0)

#define GET_VI(dst) do { \
    int _n = quic_varint_decode(in + pos, len - pos, &(dst)); \
    if (_n < 0) return -1; \
    pos += (size_t)_n; \
} while (0)

int quic_frame_encode(const quic_frame_t *f, uint8_t *out, size_t cap) {
    size_t pos = 0;
    if (f->type == QUIC_FRAME_PING || f->type == QUIC_FRAME_PADDING) {
        PUT_VI(f->type);
        return (int)pos;
    }
    if (f->type == QUIC_FRAME_ACK || f->type == QUIC_FRAME_ACK_ECN) {
        uint64_t ft = f->u.ack.has_ecn ? QUIC_FRAME_ACK_ECN : QUIC_FRAME_ACK;
        if (f->u.ack.range_count > QUIC_MAX_ACK_RANGES) return -1;
        PUT_VI(ft);
        PUT_VI(f->u.ack.largest_acked);
        PUT_VI(f->u.ack.ack_delay);
        PUT_VI(f->u.ack.range_count);
        PUT_VI(f->u.ack.first_ack_range);
        for (uint32_t i = 0; i < f->u.ack.range_count; i++) {
            PUT_VI(f->u.ack.ranges[i].gap);
            PUT_VI(f->u.ack.ranges[i].ack_range_len);
        }
        if (f->u.ack.has_ecn) {
            PUT_VI(f->u.ack.ect0_count);
            PUT_VI(f->u.ack.ect1_count);
            PUT_VI(f->u.ack.ecn_ce_count);
        }
        return (int)pos;
    }
    if (f->type == QUIC_FRAME_CRYPTO) {
        PUT_VI(QUIC_FRAME_CRYPTO);
        PUT_VI(f->u.crypto.offset);
        PUT_VI(f->u.crypto.len);
        if (cap - pos < f->u.crypto.len) return -1;
        if (f->u.crypto.len > 0) memcpy(out + pos, f->u.crypto.data, f->u.crypto.len);
        pos += f->u.crypto.len;
        return (int)pos;
    }
    if (f->type >= QUIC_FRAME_STREAM_BASE && f->type <= QUIC_FRAME_STREAM_MAX) {
        uint64_t ft = QUIC_FRAME_STREAM_BASE |
                      (f->u.stream.has_offset ? QUIC_STREAM_FLAG_OFF : 0u) |
                      (f->u.stream.has_length ? QUIC_STREAM_FLAG_LEN : 0u) |
                      (f->u.stream.fin ? QUIC_STREAM_FLAG_FIN : 0u);
        PUT_VI(ft);
        PUT_VI(f->u.stream.stream_id);
        if (f->u.stream.has_offset) PUT_VI(f->u.stream.offset);
        if (f->u.stream.has_length) PUT_VI(f->u.stream.len);
        if (cap - pos < f->u.stream.len) return -1;
        if (f->u.stream.len > 0) memcpy(out + pos, f->u.stream.data, f->u.stream.len);
        pos += f->u.stream.len;
        return (int)pos;
    }
    if (f->type == QUIC_FRAME_MAX_DATA) {
        PUT_VI(QUIC_FRAME_MAX_DATA);
        PUT_VI(f->u.max_data.max_data);
        return (int)pos;
    }
    if (f->type == QUIC_FRAME_MAX_STREAM_DATA) {
        PUT_VI(QUIC_FRAME_MAX_STREAM_DATA);
        PUT_VI(f->u.max_stream_data.stream_id);
        PUT_VI(f->u.max_stream_data.max_stream_data);
        return (int)pos;
    }
    if (f->type == QUIC_FRAME_CONN_CLOSE_TRANS || f->type == QUIC_FRAME_CONN_CLOSE_APP) {
        uint64_t ft = f->u.conn_close.is_app ? QUIC_FRAME_CONN_CLOSE_APP : QUIC_FRAME_CONN_CLOSE_TRANS;
        PUT_VI(ft);
        PUT_VI(f->u.conn_close.error_code);
        if (!f->u.conn_close.is_app) PUT_VI(f->u.conn_close.frame_type);
        PUT_VI(f->u.conn_close.reason_len);
        if (cap - pos < f->u.conn_close.reason_len) return -1;
        if (f->u.conn_close.reason_len > 0) memcpy(out + pos, f->u.conn_close.reason, f->u.conn_close.reason_len);
        pos += f->u.conn_close.reason_len;
        return (int)pos;
    }
    return -1;
}

int quic_frame_decode(const uint8_t *in, size_t len, quic_frame_t *out) {
    memset(out, 0, sizeof(*out));
    size_t pos = 0;
    uint64_t ft = 0;
    GET_VI(ft);
    out->type = ft;

    if (ft == QUIC_FRAME_PADDING || ft == QUIC_FRAME_PING) {
        return (int)pos;
    }
    if (ft == QUIC_FRAME_ACK || ft == QUIC_FRAME_ACK_ECN) {
        uint64_t rcnt = 0;
        GET_VI(out->u.ack.largest_acked);
        GET_VI(out->u.ack.ack_delay);
        GET_VI(rcnt);
        GET_VI(out->u.ack.first_ack_range);
        if (rcnt > QUIC_MAX_ACK_RANGES) return -1;
        out->u.ack.range_count = (uint32_t)rcnt;
        for (uint32_t i = 0; i < out->u.ack.range_count; i++) {
            GET_VI(out->u.ack.ranges[i].gap);
            GET_VI(out->u.ack.ranges[i].ack_range_len);
        }
        if (ft == QUIC_FRAME_ACK_ECN) {
            out->u.ack.has_ecn = 1;
            GET_VI(out->u.ack.ect0_count);
            GET_VI(out->u.ack.ect1_count);
            GET_VI(out->u.ack.ecn_ce_count);
        }
        return (int)pos;
    }
    if (ft == QUIC_FRAME_CRYPTO) {
        uint64_t clen = 0;
        GET_VI(out->u.crypto.offset);
        GET_VI(clen);
        if (clen > len - pos) return -1;
        out->u.crypto.data = in + pos;
        out->u.crypto.len = (size_t)clen;
        pos += (size_t)clen;
        return (int)pos;
    }
    if (ft >= QUIC_FRAME_STREAM_BASE && ft <= QUIC_FRAME_STREAM_MAX) {
        out->u.stream.fin = (ft & QUIC_STREAM_FLAG_FIN) != 0;
        out->u.stream.has_length = (ft & QUIC_STREAM_FLAG_LEN) != 0;
        out->u.stream.has_offset = (ft & QUIC_STREAM_FLAG_OFF) != 0;
        GET_VI(out->u.stream.stream_id);
        if (out->u.stream.has_offset) GET_VI(out->u.stream.offset);
        uint64_t slen = 0;
        if (out->u.stream.has_length) {
            GET_VI(slen);
            if (slen > len - pos) return -1;
        } else {
            slen = len - pos;
        }
        out->u.stream.data = in + pos;
        out->u.stream.len = (size_t)slen;
        pos += (size_t)slen;
        return (int)pos;
    }
    if (ft == QUIC_FRAME_MAX_DATA) {
        GET_VI(out->u.max_data.max_data);
        return (int)pos;
    }
    if (ft == QUIC_FRAME_MAX_STREAM_DATA) {
        GET_VI(out->u.max_stream_data.stream_id);
        GET_VI(out->u.max_stream_data.max_stream_data);
        return (int)pos;
    }
    if (ft == QUIC_FRAME_CONN_CLOSE_TRANS || ft == QUIC_FRAME_CONN_CLOSE_APP) {
        uint64_t rlen = 0;
        out->u.conn_close.is_app = (ft == QUIC_FRAME_CONN_CLOSE_APP);
        GET_VI(out->u.conn_close.error_code);
        if (!out->u.conn_close.is_app) GET_VI(out->u.conn_close.frame_type);
        GET_VI(rlen);
        if (rlen > len - pos) return -1;
        out->u.conn_close.reason = in + pos;
        out->u.conn_close.reason_len = (size_t)rlen;
        pos += (size_t)rlen;
        return (int)pos;
    }
    return -1;
}
