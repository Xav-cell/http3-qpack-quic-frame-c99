#ifndef QUIC_WIRE_H
#define QUIC_WIRE_H

#include <stddef.h>
#include <stdint.h>

#define QUIC_VARINT_MAX  ((1ULL << 62) - 1ULL)

/* RFC 9000 Section 12.4 Frame Types */
#define QUIC_FRAME_PADDING           0x00ULL
#define QUIC_FRAME_PING              0x01ULL
#define QUIC_FRAME_ACK               0x02ULL
#define QUIC_FRAME_ACK_ECN           0x03ULL
#define QUIC_FRAME_CRYPTO            0x06ULL
#define QUIC_FRAME_STREAM_BASE       0x08ULL
#define QUIC_FRAME_STREAM_MAX        0x0FULL
#define QUIC_FRAME_MAX_DATA          0x10ULL
#define QUIC_FRAME_MAX_STREAM_DATA   0x11ULL
#define QUIC_FRAME_CONN_CLOSE_TRANS  0x1CULL
#define QUIC_FRAME_CONN_CLOSE_APP    0x1DULL

#define QUIC_STREAM_FLAG_FIN  0x01u
#define QUIC_STREAM_FLAG_LEN  0x02u
#define QUIC_STREAM_FLAG_OFF  0x04u

#define QUIC_MAX_CID_LEN      20u
#define QUIC_MAX_ACK_RANGES   16u

typedef enum {
    QUIC_HDR_SHORT = 0,
    QUIC_HDR_LONG  = 1
} quic_hdr_form_t;

typedef enum {
    QUIC_PKT_INITIAL   = 0,
    QUIC_PKT_0RTT      = 1,
    QUIC_PKT_HANDSHAKE = 2,
    QUIC_PKT_RETRY     = 3
} quic_long_pkt_type_t;

typedef struct {
    quic_hdr_form_t      form;
    quic_long_pkt_type_t long_type;
    uint32_t             version;
    uint8_t              dcid_len;
    uint8_t              dcid[QUIC_MAX_CID_LEN];
    uint8_t              scid_len;
    uint8_t              scid[QUIC_MAX_CID_LEN];
    uint8_t              spin_bit;
    uint8_t              key_phase;
    uint8_t              pn_len;      /* 1..4 bytes */
    uint32_t             packet_num;
} quic_header_t;

typedef struct {
    uint64_t gap;
    uint64_t ack_range_len;
} quic_ack_range_t;

typedef struct {
    uint64_t type;
    union {
        struct {
            uint64_t largest_acked;
            uint64_t ack_delay;
            uint64_t first_ack_range;
            uint32_t range_count;
            quic_ack_range_t ranges[QUIC_MAX_ACK_RANGES];
            int      has_ecn;
            uint64_t ect0_count;
            uint64_t ect1_count;
            uint64_t ecn_ce_count;
        } ack;
        struct {
            uint64_t       offset;
            const uint8_t *data;
            size_t         len;
        } crypto;
        struct {
            uint64_t       stream_id;
            uint64_t       offset;
            int            has_offset;
            int            has_length;
            int            fin;
            const uint8_t *data;
            size_t         len;
        } stream;
        struct {
            uint64_t max_data;
        } max_data;
        struct {
            uint64_t stream_id;
            uint64_t max_stream_data;
        } max_stream_data;
        struct {
            int            is_app;
            uint64_t       error_code;
            uint64_t       frame_type;
            const uint8_t *reason;
            size_t         reason_len;
        } conn_close;
    } u;
} quic_frame_t;

/* RFC 9000 Section 16 Variable-Length Integers */
size_t quic_varint_len(uint64_t v);
int    quic_varint_encode(uint64_t v, uint8_t *out, size_t cap);
int    quic_varint_decode(const uint8_t *in, size_t len, uint64_t *out_val);

/* QUIC Long & Short Packet Headers */
int quic_hdr_encode(const quic_header_t *hdr, uint8_t *out, size_t cap);
int quic_hdr_decode(const uint8_t *in, size_t len, uint8_t short_dcid_len, quic_header_t *out);

/* QUIC Core Frames */
int quic_frame_encode(const quic_frame_t *f, uint8_t *out, size_t cap);
int quic_frame_decode(const uint8_t *in, size_t len, quic_frame_t *out);

#endif /* QUIC_WIRE_H */
