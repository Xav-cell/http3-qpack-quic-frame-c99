#include "http3_qpack.h"
#include "qpack_huffman.h"
#include "quic_wire.h"

#include <string.h>

/* Complete RFC 9204 Appendix A 99-Entry Static Table (indices 0..98) */
static const qpack_static_entry_t QPACK_STATIC_TABLE[QPACK_STATIC_TABLE_LEN] = {
    {":authority", ""},
    {":path", "/"},
    {"age", "0"},
    {"content-disposition", ""},
    {"content-length", "0"},
    {"cookie", ""},
    {"date", ""},
    {"etag", ""},
    {"if-modified-since", ""},
    {"if-none-match", ""},
    {"last-modified", ""},
    {"link", ""},
    {"location", ""},
    {"referer", ""},
    {"set-cookie", ""},
    {":method", "CONNECT"},
    {":method", "DELETE"},
    {":method", "GET"},
    {":method", "HEAD"},
    {":method", "OPTIONS"},
    {":method", "POST"},
    {":method", "PUT"},
    {":scheme", "http"},
    {":scheme", "https"},
    {":status", "103"},
    {":status", "200"},
    {":status", "304"},
    {":status", "404"},
    {":status", "503"},
    {"accept", "*/*"},
    {"accept", "application/dns-message"},
    {"accept-encoding", "gzip, deflate, br"},
    {"accept-ranges", "bytes"},
    {"access-control-allow-headers", "cache-control"},
    {"access-control-allow-headers", "content-type"},
    {"access-control-allow-origin", "*"},
    {"cache-control", "max-age=0"},
    {"cache-control", "max-age=2592000"},
    {"cache-control", "max-age=604800"},
    {"cache-control", "no-cache"},
    {"cache-control", "no-store"},
    {"cache-control", "public, max-age=31536000"},
    {"content-encoding", "br"},
    {"content-encoding", "gzip"},
    {"content-type", "application/dns-message"},
    {"content-type", "application/javascript"},
    {"content-type", "application/json"},
    {"content-type", "application/x-www-form-urlencoded"},
    {"content-type", "image/gif"},
    {"content-type", "image/jpeg"},
    {"content-type", "image/png"},
    {"content-type", "text/css"},
    {"content-type", "text/html; charset=utf-8"},
    {"content-type", "text/plain"},
    {"content-type", "text/plain;charset=utf-8"},
    {"range", "bytes=0-"},
    {"strict-transport-security", "max-age=31536000"},
    {"strict-transport-security", "max-age=31536000; includesubdomains"},
    {"strict-transport-security", "max-age=31536000; includesubdomains; preload"},
    {"vary", "accept-encoding"},
    {"vary", "origin"},
    {"x-content-type-options", "nosniff"},
    {"x-xss-protection", "1; mode=block"},
    {":status", "100"},
    {":status", "204"},
    {":status", "206"},
    {":status", "302"},
    {":status", "400"},
    {":status", "403"},
    {":status", "421"},
    {":status", "425"},
    {":status", "500"},
    {"accept-language", ""},
    {"access-control-allow-credentials", "FALSE"},
    {"access-control-allow-credentials", "TRUE"},
    {"access-control-allow-headers", "*"},
    {"access-control-allow-methods", "get"},
    {"access-control-allow-methods", "get, post, options"},
    {"access-control-allow-methods", "options"},
    {"access-control-expose-headers", "content-length"},
    {"access-control-request-headers", "content-type"},
    {"access-control-request-method", "get"},
    {"access-control-request-method", "post"},
    {"alt-svc", "clear"},
    {"authorization", ""},
    {"content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"},
    {"early-data", "1"},
    {"expect-ct", ""},
    {"forwarded", ""},
    {"if-range", ""},
    {"origin", ""},
    {"purpose", "prefetch"},
    {"server", ""},
    {"timing-allow-origin", "*"},
    {"upgrade-insecure-requests", "1"},
    {"user-agent", ""},
    {"x-forwarded-for", ""},
    {"x-frame-options", "deny"},
    {"x-frame-options", "sameorigin"}
};

const qpack_static_entry_t *qpack_static_get(size_t index) {
    if (index >= QPACK_STATIC_TABLE_LEN) return NULL;
    return &QPACK_STATIC_TABLE[index];
}

int qpack_prefint_encode(uint64_t val, uint8_t prefix_bits, uint8_t first_byte_mask, uint8_t *out, size_t cap) {
    if (prefix_bits < 1u || prefix_bits > 8u || cap < 1u) return -1;
    uint64_t max_pref = (1ULL << prefix_bits) - 1ULL;
    size_t pos = 0;

    if (val < max_pref) {
        out[pos++] = (uint8_t)(first_byte_mask | (uint8_t)val);
        return (int)pos;
    }

    out[pos++] = (uint8_t)(first_byte_mask | (uint8_t)max_pref);
    val -= max_pref;
    while (val >= 128ULL) {
        if (pos >= cap) return -1;
        out[pos++] = (uint8_t)((val & 0x7Fu) | 0x80u);
        val >>= 7;
    }
    if (pos >= cap) return -1;
    out[pos++] = (uint8_t)val;
    return (int)pos;
}

int qpack_prefint_decode(const uint8_t *in, size_t len, uint8_t prefix_bits, uint64_t *out_val) {
    if (prefix_bits < 1u || prefix_bits > 8u || len < 1u) return -1;
    uint64_t max_pref = (1ULL << prefix_bits) - 1ULL;
    uint64_t val = (uint64_t)(in[0] & (uint8_t)max_pref);
    size_t pos = 1u;

    if (val < max_pref) {
        *out_val = val;
        return (int)pos;
    }

    unsigned int shift = 0;
    while (pos < len) {
        uint8_t b = in[pos++];
        if (shift >= 56u) return -1; /* Overflow guard */
        val += ((uint64_t)(b & 0x7Fu)) << shift;
        shift += 7u;
        if ((b & 0x80u) == 0u) {
            *out_val = val;
            return (int)pos;
        }
    }
    return -1; /* Truncated continuation */
}

void qpack_dyn_init(qpack_dyn_table_t *t, size_t capacity_bytes) {
    memset(t, 0, sizeof(*t));
    t->capacity = capacity_bytes;
}

int qpack_dyn_insert(qpack_dyn_table_t *t, const char *name, size_t nlen, const char *val, size_t vlen) {
    if (nlen >= QPACK_MAX_NAME_LEN || vlen >= QPACK_MAX_VAL_LEN) return -1;
    size_t esz = nlen + vlen + 32u;
    if (esz > t->capacity) return -1;

    /* FIFO eviction until capacity and ring slot are available */
    while (t->count > 0 && (t->bytes_used + esz > t->capacity || t->count >= QPACK_RING_SLOTS)) {
        t->bytes_used -= t->entries[t->head].entry_size;
        t->head = (t->head + 1u) % QPACK_RING_SLOTS;
        t->count--;
        t->evictions++;
    }

    size_t slot = (t->head + t->count) % QPACK_RING_SLOTS;
    qpack_header_t *e = &t->entries[slot];
    memcpy(e->name, name, nlen);
    e->name[nlen] = '\0';
    e->name_len = nlen;
    memcpy(e->value, val, vlen);
    e->value[vlen] = '\0';
    e->value_len = vlen;
    e->entry_size = esz;

    t->count++;
    t->bytes_used += esz;
    t->insert_count++;
    return 0;
}

/* Relative index 0 = most recently inserted entry */
const qpack_header_t *qpack_dyn_get_rel(const qpack_dyn_table_t *t, size_t rel_idx) {
    if (rel_idx >= t->count) return NULL;
    size_t newest = (t->head + t->count - 1u) % QPACK_RING_SLOTS;
    size_t slot = (newest + QPACK_RING_SLOTS - rel_idx) % QPACK_RING_SLOTS;
    return &t->entries[slot];
}

static int encode_string(const char *s, size_t slen, int use_huff, uint8_t prefix_bits, uint8_t base_mask, uint8_t *out, size_t cap) {
    size_t hlen = use_huff ? qpack_huffman_encoded_len((const uint8_t *)s, slen) : slen;
    int do_huff = (use_huff && hlen < slen);
    uint8_t hbit = (uint8_t)(do_huff ? (1u << prefix_bits) : 0u);
    size_t wire_len = do_huff ? hlen : slen;

    int n = qpack_prefint_encode(wire_len, prefix_bits, (uint8_t)(base_mask | hbit), out, cap);
    if (n < 0) return -1;
    size_t pos = (size_t)n;
    if (cap - pos < wire_len) return -1;

    if (do_huff) {
        int hn = qpack_huffman_encode((const uint8_t *)s, slen, out + pos, cap - pos);
        if (hn < 0) return -1;
        pos += (size_t)hn;
    } else if (slen > 0) {
        memcpy(out + pos, s, slen);
        pos += slen;
    }
    return (int)pos;
}

static int decode_string(const uint8_t *in, size_t len, uint8_t prefix_bits, char *out, size_t out_cap, size_t *out_len) {
    if (len < 1u) return -1;
    int is_huff = (in[0] & (1u << prefix_bits)) != 0u;
    uint64_t slen = 0;
    int n = qpack_prefint_decode(in, len, prefix_bits, &slen);
    if (n < 0 || slen > len - (size_t)n) return -1;
    size_t pos = (size_t)n;

    if (is_huff) {
        int dn = qpack_huffman_decode(in + pos, (size_t)slen, (uint8_t *)out, out_cap - 1u);
        if (dn < 0) return -1;
        out[dn] = '\0';
        *out_len = (size_t)dn;
    } else {
        if (slen >= out_cap) return -1;
        if (slen > 0) memcpy(out, in + pos, (size_t)slen);
        out[slen] = '\0';
        *out_len = (size_t)slen;
    }
    return (int)(pos + (size_t)slen);
}

static int find_static(const char *name, size_t nlen, const char *val, size_t vlen, int *name_match) {
    *name_match = -1;
    for (size_t i = 0; i < QPACK_STATIC_TABLE_LEN; i++) {
        if (strlen(QPACK_STATIC_TABLE[i].name) == nlen && memcmp(QPACK_STATIC_TABLE[i].name, name, nlen) == 0) {
            if (*name_match < 0) *name_match = (int)i;
            if (strlen(QPACK_STATIC_TABLE[i].value) == vlen && memcmp(QPACK_STATIC_TABLE[i].value, val, vlen) == 0) {
                return (int)i;
            }
        }
    }
    return -1;
}

static int find_dynamic(const qpack_dyn_table_t *t, const char *name, size_t nlen, const char *val, size_t vlen) {
    if (!t) return -1;
    for (size_t r = 0; r < t->count; r++) {
        const qpack_header_t *e = qpack_dyn_get_rel(t, r);
        if (e && e->name_len == nlen && e->value_len == vlen &&
            memcmp(e->name, name, nlen) == 0 && memcmp(e->value, val, vlen) == 0) {
            return (int)r;
        }
    }
    return -1;
}

int qpack_encode_headers(
    qpack_dyn_table_t *enc_table,
    qpack_mode_t mode,
    const qpack_header_t *hdrs,
    size_t hdr_count,
    uint8_t *enc_stream_out,
    size_t enc_stream_cap,
    size_t *enc_stream_written,
    uint8_t *block_out,
    size_t block_cap
) {
    int use_huff = (mode != QPACK_MODE_STATIC_ONLY);
    int use_dyn  = (mode == QPACK_MODE_FULL_DYNAMIC && enc_table != NULL);
    size_t epos = 0;

    /* Pass 1 (Dynamic mode): insert non-static headers into dynamic table and emit encoder stream instructions */
    if (use_dyn) {
        for (size_t i = 0; i < hdr_count; i++) {
            int static_nm = -1;
            int static_exact = find_static(hdrs[i].name, hdrs[i].name_len, hdrs[i].value, hdrs[i].value_len, &static_nm);
            if (static_exact >= 0) continue;
            if (find_dynamic(enc_table, hdrs[i].name, hdrs[i].name_len, hdrs[i].value, hdrs[i].value_len) >= 0) continue;

            if (qpack_dyn_insert(enc_table, hdrs[i].name, hdrs[i].name_len, hdrs[i].value, hdrs[i].value_len) == 0) {
                if (enc_stream_out) {
                    if (static_nm >= 0) {
                        /* RFC 9204 Sec 4.3.2: Insert With Name Reference (Static T=1 -> 0xC0, 6-bit prefix) */
                        int n = qpack_prefint_encode((uint64_t)static_nm, 6u, 0xC0u, enc_stream_out + epos, enc_stream_cap - epos);
                        if (n < 0) return -1;
                        epos += (size_t)n;
                        n = encode_string(hdrs[i].value, hdrs[i].value_len, use_huff, 7u, 0x00u, enc_stream_out + epos, enc_stream_cap - epos);
                        if (n < 0) return -1;
                        epos += (size_t)n;
                    } else {
                        /* RFC 9204 Sec 4.3.3: Insert With Literal Name (0x40, 5-bit prefix + H bit at 0x20) */
                        int n = encode_string(hdrs[i].name, hdrs[i].name_len, use_huff, 5u, 0x40u, enc_stream_out + epos, enc_stream_cap - epos);
                        if (n < 0) return -1;
                        epos += (size_t)n;
                        n = encode_string(hdrs[i].value, hdrs[i].value_len, use_huff, 7u, 0x00u, enc_stream_out + epos, enc_stream_cap - epos);
                        if (n < 0) return -1;
                        epos += (size_t)n;
                    }
                }
            }
        }
    }
    if (enc_stream_written) *enc_stream_written = epos;

    /* Pass 2: Emit Field Section Prefix (Required Insert Count + Delta Base = 0) */
    size_t pos = 0;
    uint64_t ric = use_dyn ? enc_table->insert_count : 0ULL;
    int n = qpack_prefint_encode(ric, 8u, 0x00u, block_out + pos, block_cap - pos);
    if (n < 0) return -1;
    pos += (size_t)n;
    n = qpack_prefint_encode(0ULL, 7u, 0x00u, block_out + pos, block_cap - pos);
    if (n < 0) return -1;
    pos += (size_t)n;

    /* Emit each header line */
    for (size_t i = 0; i < hdr_count; i++) {
        int static_nm = -1;
        int static_exact = find_static(hdrs[i].name, hdrs[i].name_len, hdrs[i].value, hdrs[i].value_len, &static_nm);
        if (static_exact >= 0) {
            /* Indexed Field Line, Static (T=1 -> 0xC0, 6-bit prefix) */
            n = qpack_prefint_encode((uint64_t)static_exact, 6u, 0xC0u, block_out + pos, block_cap - pos);
            if (n < 0) return -1;
            pos += (size_t)n;
            continue;
        }
        if (use_dyn) {
            int dyn_rel = find_dynamic(enc_table, hdrs[i].name, hdrs[i].name_len, hdrs[i].value, hdrs[i].value_len);
            if (dyn_rel >= 0) {
                /* Indexed Field Line, Dynamic (T=0 -> 0x80, 6-bit prefix) */
                n = qpack_prefint_encode((uint64_t)dyn_rel, 6u, 0x80u, block_out + pos, block_cap - pos);
                if (n < 0) return -1;
                pos += (size_t)n;
                continue;
            }
        }
        if (static_nm >= 0) {
            /* Literal Field Line With Name Reference, Static (0x50, 4-bit prefix) */
            n = qpack_prefint_encode((uint64_t)static_nm, 4u, 0x50u, block_out + pos, block_cap - pos);
            if (n < 0) return -1;
            pos += (size_t)n;
            n = encode_string(hdrs[i].value, hdrs[i].value_len, use_huff, 7u, 0x00u, block_out + pos, block_cap - pos);
            if (n < 0) return -1;
            pos += (size_t)n;
        } else {
            /* Literal Field Line With Literal Name (0x20, 3-bit prefix + H bit at 0x08) */
            n = encode_string(hdrs[i].name, hdrs[i].name_len, use_huff, 3u, 0x20u, block_out + pos, block_cap - pos);
            if (n < 0) return -1;
            pos += (size_t)n;
            n = encode_string(hdrs[i].value, hdrs[i].value_len, use_huff, 7u, 0x00u, block_out + pos, block_cap - pos);
            if (n < 0) return -1;
            pos += (size_t)n;
        }
    }
    return (int)pos;
}

int qpack_apply_encoder_stream(qpack_dyn_table_t *dec_table, const uint8_t *in, size_t len) {
    size_t pos = 0;
    while (pos < len) {
        uint8_t b = in[pos];
        if (b & 0x80u) {
            /* Insert With Name Reference */
            int is_static = (b & 0x40u) != 0u;
            uint64_t idx = 0;
            int n = qpack_prefint_decode(in + pos, len - pos, 6u, &idx);
            if (n < 0) return -1;
            pos += (size_t)n;

            char val[QPACK_MAX_VAL_LEN];
            size_t vlen = 0;
            n = decode_string(in + pos, len - pos, 7u, val, sizeof(val), &vlen);
            if (n < 0) return -1;
            pos += (size_t)n;

            if (is_static) {
                const qpack_static_entry_t *se = qpack_static_get((size_t)idx);
                if (!se) return -1;
                if (qpack_dyn_insert(dec_table, se->name, strlen(se->name), val, vlen) != 0) return -1;
            } else {
                const qpack_header_t *de = qpack_dyn_get_rel(dec_table, (size_t)idx);
                if (!de) return -1;
                char ncopy[QPACK_MAX_NAME_LEN];
                size_t nlen = de->name_len;
                memcpy(ncopy, de->name, nlen + 1u);
                if (qpack_dyn_insert(dec_table, ncopy, nlen, val, vlen) != 0) return -1;
            }
        } else if (b & 0x40u) {
            /* Insert With Literal Name */
            char name[QPACK_MAX_NAME_LEN], val[QPACK_MAX_VAL_LEN];
            size_t nlen = 0, vlen = 0;
            int n = decode_string(in + pos, len - pos, 5u, name, sizeof(name), &nlen);
            if (n < 0) return -1;
            pos += (size_t)n;
            n = decode_string(in + pos, len - pos, 7u, val, sizeof(val), &vlen);
            if (n < 0) return -1;
            pos += (size_t)n;
            if (qpack_dyn_insert(dec_table, name, nlen, val, vlen) != 0) return -1;
        } else {
            return -1;
        }
    }
    return 0;
}

int qpack_decode_headers(
    const qpack_dyn_table_t *dec_table,
    const uint8_t *block,
    size_t block_len,
    qpack_header_t *out_hdrs,
    size_t max_hdrs,
    size_t *out_count
) {
    size_t pos = 0;
    uint64_t ric = 0, dbase = 0;
    int n = qpack_prefint_decode(block + pos, block_len - pos, 8u, &ric);
    if (n < 0) return -1;
    pos += (size_t)n;
    n = qpack_prefint_decode(block + pos, block_len - pos, 7u, &dbase);
    if (n < 0) return -1;
    pos += (size_t)n;
    (void)dbase;

    if (ric > 0 && (!dec_table || dec_table->insert_count < ric)) return -1;

    size_t cnt = 0;
    while (pos < block_len) {
        if (cnt >= max_hdrs) return -1;
        qpack_header_t *h = &out_hdrs[cnt];
        uint8_t b = block[pos];

        if (b & 0x80u) {
            /* Indexed Field Line */
            int is_static = (b & 0x40u) != 0u;
            uint64_t idx = 0;
            n = qpack_prefint_decode(block + pos, block_len - pos, 6u, &idx);
            if (n < 0) return -1;
            pos += (size_t)n;
            if (is_static) {
                const qpack_static_entry_t *se = qpack_static_get((size_t)idx);
                if (!se) return -1;
                h->name_len = strlen(se->name);
                h->value_len = strlen(se->value);
                memcpy(h->name, se->name, h->name_len + 1u);
                memcpy(h->value, se->value, h->value_len + 1u);
            } else {
                if (!dec_table) return -1;
                const qpack_header_t *de = qpack_dyn_get_rel(dec_table, (size_t)idx);
                if (!de) return -1;
                *h = *de;
            }
            cnt++;
        } else if (b & 0x40u) {
            /* Literal Field Line With Name Reference */
            int is_static = (b & 0x10u) != 0u;
            uint64_t idx = 0;
            n = qpack_prefint_decode(block + pos, block_len - pos, 4u, &idx);
            if (n < 0) return -1;
            pos += (size_t)n;
            if (is_static) {
                const qpack_static_entry_t *se = qpack_static_get((size_t)idx);
                if (!se) return -1;
                h->name_len = strlen(se->name);
                memcpy(h->name, se->name, h->name_len + 1u);
            } else {
                if (!dec_table) return -1;
                const qpack_header_t *de = qpack_dyn_get_rel(dec_table, (size_t)idx);
                if (!de) return -1;
                h->name_len = de->name_len;
                memcpy(h->name, de->name, h->name_len + 1u);
            }
            n = decode_string(block + pos, block_len - pos, 7u, h->value, sizeof(h->value), &h->value_len);
            if (n < 0) return -1;
            pos += (size_t)n;
            cnt++;
        } else if (b & 0x20u) {
            /* Literal Field Line With Literal Name */
            n = decode_string(block + pos, block_len - pos, 3u, h->name, sizeof(h->name), &h->name_len);
            if (n < 0) return -1;
            pos += (size_t)n;
            n = decode_string(block + pos, block_len - pos, 7u, h->value, sizeof(h->value), &h->value_len);
            if (n < 0) return -1;
            pos += (size_t)n;
            cnt++;
        } else {
            return -1;
        }
    }

    *out_count = cnt;
    return 0;
}

/* -------------------------------------------------------------------------
 * RFC 9114 HTTP/3 Framing (DATA, HEADERS, SETTINGS)
 * ------------------------------------------------------------------------- */

int h3_frame_encode_raw(uint64_t frame_type, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t cap) {
    size_t pos = 0;
    int n = quic_varint_encode(frame_type, out + pos, cap - pos);
    if (n < 0) return -1;
    pos += (size_t)n;
    n = quic_varint_encode((uint64_t)payload_len, out + pos, cap - pos);
    if (n < 0) return -1;
    pos += (size_t)n;
    if (cap - pos < payload_len) return -1;
    if (payload_len > 0 && payload) memcpy(out + pos, payload, payload_len);
    pos += payload_len;
    return (int)pos;
}

int h3_frame_decode_raw(const uint8_t *in, size_t len, uint64_t *out_type, const uint8_t **out_payload, size_t *out_len) {
    size_t pos = 0;
    uint64_t ft = 0, flen = 0;
    int n = quic_varint_decode(in + pos, len - pos, &ft);
    if (n < 0) return -1;
    pos += (size_t)n;
    n = quic_varint_decode(in + pos, len - pos, &flen);
    if (n < 0 || flen > len - pos) return -1;
    pos += (size_t)n;
    *out_type = ft;
    *out_payload = in + pos;
    *out_len = (size_t)flen;
    return (int)(pos + (size_t)flen);
}

int h3_settings_encode(const h3_setting_t *settings, size_t count, uint8_t *out, size_t cap) {
    uint8_t tmp[512];
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        int n = quic_varint_encode(settings[i].id, tmp + pos, sizeof(tmp) - pos);
        if (n < 0) return -1;
        pos += (size_t)n;
        n = quic_varint_encode(settings[i].value, tmp + pos, sizeof(tmp) - pos);
        if (n < 0) return -1;
        pos += (size_t)n;
    }
    return h3_frame_encode_raw(H3_FRAME_SETTINGS, tmp, pos, out, cap);
}

int h3_settings_decode(const uint8_t *payload, size_t len, h3_setting_t *out, size_t max_count, size_t *out_count) {
    size_t pos = 0, cnt = 0;
    while (pos < len) {
        if (cnt >= max_count) return -1;
        int n = quic_varint_decode(payload + pos, len - pos, &out[cnt].id);
        if (n < 0) return -1;
        pos += (size_t)n;
        n = quic_varint_decode(payload + pos, len - pos, &out[cnt].value);
        if (n < 0) return -1;
        pos += (size_t)n;
        cnt++;
    }
    *out_count = cnt;
    return 0;
}
