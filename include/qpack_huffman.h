#ifndef QPACK_HUFFMAN_H
#define QPACK_HUFFMAN_H

#include <stddef.h>
#include <stdint.h>

/* Compute exact encoded byte length of data under RFC 7541 Appendix B Huffman code */
size_t qpack_huffman_encoded_len(const uint8_t *in, size_t in_len);

/* Encode bytes with RFC 7541 canonical Huffman + EOS 1-bit padding. Returns bytes written or <0. */
int qpack_huffman_encode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

/* Decode RFC 7541 Huffman bytes with strict EOS padding validation. Returns bytes written or <0. */
int qpack_huffman_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap);

#endif /* QPACK_HUFFMAN_H */
