#ifndef HTTP3_QPACK_H
#define HTTP3_QPACK_H

#include <stddef.h>
#include <stdint.h>

/* RFC 9114 HTTP/3 Frame Types */
#define H3_FRAME_DATA      0x00ULL
#define H3_FRAME_HEADERS   0x01ULL
#define H3_FRAME_SETTINGS  0x04ULL

/* RFC 9204 QPACK Static Table Size */
#define QPACK_STATIC_TABLE_LEN 99u
#define QPACK_RING_SLOTS       128u
#define QPACK_MAX_NAME_LEN     128u
#define QPACK_MAX_VAL_LEN      512u
#define QPACK_MAX_HEADERS      64u

typedef struct {
    const char *name;
    const char *value;
} qpack_static_entry_t;

typedef struct {
    char   name[QPACK_MAX_NAME_LEN];
    size_t name_len;
    char   value[QPACK_MAX_VAL_LEN];
    size_t value_len;
    size_t entry_size; /* RFC 9204 Sec 3.2.1: name_len + value_len + 32 */
} qpack_header_t;

typedef struct {
    qpack_header_t entries[QPACK_RING_SLOTS];
    size_t         head;         /* Oldest entry slot */
    size_t         count;        /* Active entries */
    size_t         bytes_used;
    size_t         capacity;
    uint64_t       insert_count; /* Monotonic total insertions */
    uint64_t       evictions;
} qpack_dyn_table_t;

typedef enum {
    QPACK_MODE_STATIC_ONLY    = 0,
    QPACK_MODE_STATIC_HUFFMAN = 1,
    QPACK_MODE_FULL_DYNAMIC   = 2
} qpack_mode_t;

typedef struct {
    uint64_t id;
    uint64_t value;
} h3_setting_t;

/* RFC 9204 Static Table lookup */
const qpack_static_entry_t *qpack_static_get(size_t index);

/* RFC 9204 Prefix Integer Codec (N = 1..8) */
int qpack_prefint_encode(uint64_t val, uint8_t prefix_bits, uint8_t first_byte_mask, uint8_t *out, size_t cap);
int qpack_prefint_decode(const uint8_t *in, size_t len, uint8_t prefix_bits, uint64_t *out_val);

/* RFC 9204 Dynamic Ring Table with FIFO Eviction */
void qpack_dyn_init(qpack_dyn_table_t *t, size_t capacity_bytes);
int  qpack_dyn_insert(qpack_dyn_table_t *t, const char *name, size_t nlen, const char *val, size_t vlen);
const qpack_header_t *qpack_dyn_get_rel(const qpack_dyn_table_t *t, size_t rel_idx);

/* QPACK Field Section Encode & Decode (with optional Encoder Stream dynamic table updates) */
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
);

int qpack_apply_encoder_stream(qpack_dyn_table_t *dec_table, const uint8_t *in, size_t len);

int qpack_decode_headers(
    const qpack_dyn_table_t *dec_table,
    const uint8_t *block,
    size_t block_len,
    qpack_header_t *out_hdrs,
    size_t max_hdrs,
    size_t *out_count
);

/* RFC 9114 HTTP/3 Frame Framing (DATA, HEADERS, SETTINGS) */
int h3_frame_encode_raw(uint64_t frame_type, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t cap);
int h3_frame_decode_raw(const uint8_t *in, size_t len, uint64_t *out_type, const uint8_t **out_payload, size_t *out_len);
int h3_settings_encode(const h3_setting_t *settings, size_t count, uint8_t *out, size_t cap);
int h3_settings_decode(const uint8_t *payload, size_t len, h3_setting_t *out, size_t max_count, size_t *out_count);

#endif /* HTTP3_QPACK_H */
