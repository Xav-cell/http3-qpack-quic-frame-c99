#include "qpack_huffman.h"

#include <string.h>

typedef struct {
    uint32_t code;
    uint8_t  bits;
} huff_sym_t;

/* Exact RFC 7541 Appendix B 256-symbol canonical Huffman table (LSB-aligned codes) */
static const huff_sym_t RFC7541_HUFF[256] = {
    {0x1ff8u,13},{0x7fffd8u,23},{0xfffffe2u,28},{0xfffffe3u,28},{0xfffffe4u,28},{0xfffffe5u,28},{0xfffffe6u,28},{0xfffffe7u,28},
    {0xfffffe8u,28},{0xffffeau,24},{0x3ffffffcu,30},{0xfffffe9u,28},{0xfffffeau,28},{0x3ffffffdu,30},{0xfffffebu,28},{0xfffffecu,28},
    {0xfffffedu,28},{0xfffffeeu,28},{0xfffffefu,28},{0xffffff0u,28},{0xffffff1u,28},{0xffffff2u,28},{0x3ffffffeu,30},{0xffffff3u,28},
    {0xffffff4u,28},{0xffffff5u,28},{0xffffff6u,28},{0xffffff7u,28},{0xffffff8u,28},{0xffffff9u,28},{0xffffffau,28},{0xffffffbu,28},
    {0x14u,6},{0x3f8u,10},{0x3f9u,10},{0xffau,12},{0x1ff9u,13},{0x15u,6},{0xf8u,8},{0x7fau,11},
    {0x3fau,10},{0x3fbu,10},{0xf9u,8},{0x7fbu,11},{0xfau,8},{0x16u,6},{0x17u,6},{0x18u,6},
    {0x0u,5},{0x1u,5},{0x2u,5},{0x19u,6},{0x1au,6},{0x1bu,6},{0x1cu,6},{0x1du,6},
    {0x1eu,6},{0x1fu,6},{0x5cu,7},{0xfbu,8},{0x7ffcu,15},{0x20u,6},{0xffbu,12},{0x3fcu,10},
    {0x1ffau,13},{0x21u,6},{0x5du,7},{0x5eu,7},{0x5fu,7},{0x60u,7},{0x61u,7},{0x62u,7},
    {0x63u,7},{0x64u,7},{0x65u,7},{0x66u,7},{0x67u,7},{0x68u,7},{0x69u,7},{0x6au,7},
    {0x6bu,7},{0x6cu,7},{0x6du,7},{0x6eu,7},{0x6fu,7},{0x70u,7},{0x71u,7},{0x72u,7},
    {0xfcu,8},{0x73u,7},{0xfdu,8},{0x1ffbu,13},{0x7fff0u,19},{0x1ffcu,13},{0x3ffcu,14},{0x22u,6},
    {0x7ffdu,15},{0x3u,5},{0x23u,6},{0x4u,5},{0x24u,6},{0x5u,5},{0x25u,6},{0x26u,6},
    {0x27u,6},{0x6u,5},{0x74u,7},{0x75u,7},{0x28u,6},{0x29u,6},{0x2au,6},{0x7u,5},
    {0x2bu,6},{0x76u,7},{0x2cu,6},{0x8u,5},{0x9u,5},{0x2du,6},{0x77u,7},{0x78u,7},
    {0x79u,7},{0x7au,7},{0x7bu,7},{0x7ffeu,15},{0x7fcu,11},{0x3ffdu,14},{0x1ffdu,13},{0xffffffcu,28},
    {0xfffe6u,20},{0x3fffd2u,22},{0xfffe7u,20},{0xfffe8u,20},{0x3fffd3u,22},{0x3fffd4u,22},{0x3fffd5u,22},{0x7fffd9u,23},
    {0x3fffd6u,22},{0x7fffdau,23},{0x7fffdbu,23},{0x7fffdcu,23},{0x7fffddu,23},{0x7fffdeu,23},{0xffffebu,24},{0x7fffdfu,23},
    {0xffffecu,24},{0xffffedu,24},{0x3fffd7u,22},{0x7fffe0u,23},{0xffffeeu,24},{0x7fffe1u,23},{0x7fffe2u,23},{0x7fffe3u,23},
    {0x7fffe4u,23},{0x1fffdcu,21},{0x3fffd8u,22},{0x7fffe5u,23},{0x3fffd9u,22},{0x7fffe6u,23},{0x7fffe7u,23},{0xffffefu,24},
    {0x3fffdau,22},{0x1fffddu,21},{0xfffe9u,20},{0x3fffdbu,22},{0x3fffdcu,22},{0x7fffe8u,23},{0x7fffe9u,23},{0x1fffdeu,21},
    {0x7fffeau,23},{0x3fffddu,22},{0x3fffdeu,22},{0xfffff0u,24},{0x1fffdfu,21},{0x3fffdfu,22},{0x7fffebu,23},{0x7fffecu,23},
    {0x1fffe0u,21},{0x1fffe1u,21},{0x3fffe0u,22},{0x1fffe2u,21},{0x7fffedu,23},{0x3fffe1u,22},{0x7fffeeu,23},{0x7fffefu,23},
    {0xfffeau,20},{0x3fffe2u,22},{0x3fffe3u,22},{0x3fffe4u,22},{0x7ffff0u,23},{0x3fffe5u,22},{0x3fffe6u,22},{0x7ffff1u,23},
    {0x3ffffe0u,26},{0x3ffffe1u,26},{0xfffebu,20},{0x7fff1u,19},{0x3fffe7u,22},{0x7ffff2u,23},{0x3fffe8u,22},{0x1ffffecu,25},
    {0x3ffffe2u,26},{0x3ffffe3u,26},{0x3ffffe4u,26},{0x7ffffdeu,27},{0x7ffffdfu,27},{0x3ffffe5u,26},{0xfffff1u,24},{0x1ffffedu,25},
    {0x7fff2u,19},{0x1fffe3u,21},{0x3ffffe6u,26},{0x7ffffe0u,27},{0x7ffffe1u,27},{0x3ffffe7u,26},{0x7ffffe2u,27},{0xfffff2u,24},
    {0x1fffe4u,21},{0x1fffe5u,21},{0x3ffffe8u,26},{0x3ffffe9u,26},{0xffffffdu,28},{0x7ffffe3u,27},{0x7ffffe4u,27},{0x7ffffe5u,27},
    {0xfffecu,20},{0xfffff3u,24},{0xfffedu,20},{0x1fffe6u,21},{0x3fffe9u,22},{0x1fffe7u,21},{0x1fffe8u,21},{0x7ffff3u,23},
    {0x3fffeau,22},{0x3fffebu,22},{0x1ffffeeu,25},{0x1ffffefu,25},{0xfffff4u,24},{0xfffff5u,24},{0x3ffffeau,26},{0x7ffff4u,23},
    {0x3ffffebu,26},{0x7ffffe6u,27},{0x3ffffecu,26},{0x3ffffedu,26},{0x7ffffe7u,27},{0x7ffffe8u,27},{0x7ffffe9u,27},{0x7ffffeau,27},
    {0x7ffffebu,27},{0xffffffeu,28},{0x7ffffecu,27},{0x7ffffedu,27},{0x7ffffeeu,27},{0x7ffffefu,27},{0x7fffff0u,27},{0x3ffffeeu,26}
};

/* Binary decoding trie built once lazily (at most 512 nodes for 256 symbols) */
typedef struct {
    int16_t child[2];
    int16_t sym; /* >= 0 for leaf symbol, -1 for internal */
} huff_node_t;

static huff_node_t g_trie[600];
static int         g_trie_nodes = 0;

static void ensure_trie_built(void) {
    if (g_trie_nodes > 0) return;
    g_trie[0].child[0] = -1;
    g_trie[0].child[1] = -1;
    g_trie[0].sym = -1;
    g_trie_nodes = 1;

    for (int s = 0; s < 256; s++) {
        uint32_t code = RFC7541_HUFF[s].code;
        uint8_t bits = RFC7541_HUFF[s].bits;
        int cur = 0;
        for (int b = (int)bits - 1; b >= 0; b--) {
            int bit = (int)((code >> b) & 1u);
            if (g_trie[cur].child[bit] < 0) {
                int nid = g_trie_nodes++;
                g_trie[nid].child[0] = -1;
                g_trie[nid].child[1] = -1;
                g_trie[nid].sym = -1;
                g_trie[cur].child[bit] = (int16_t)nid;
            }
            cur = g_trie[cur].child[bit];
        }
        g_trie[cur].sym = (int16_t)s;
    }
}

size_t qpack_huffman_encoded_len(const uint8_t *in, size_t in_len) {
    uint64_t total_bits = 0;
    for (size_t i = 0; i < in_len; i++) {
        total_bits += RFC7541_HUFF[in[i]].bits;
    }
    return (size_t)((total_bits + 7ULL) / 8ULL);
}

int qpack_huffman_encode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    uint64_t acc = 0;
    int acc_bits = 0;
    size_t pos = 0;

    for (size_t i = 0; i < in_len; i++) {
        uint32_t code = RFC7541_HUFF[in[i]].code;
        int bits = RFC7541_HUFF[in[i]].bits;
        acc = (acc << bits) | code;
        acc_bits += bits;
        while (acc_bits >= 8) {
            if (pos >= out_cap) return -1;
            acc_bits -= 8;
            out[pos++] = (uint8_t)((acc >> acc_bits) & 0xFFu);
        }
    }

    if (acc_bits > 0) {
        if (pos >= out_cap) return -1;
        int pad = 8 - acc_bits;
        /* RFC 7541 Sec 5.2: pad with most significant bits of EOS (all 1s) */
        out[pos++] = (uint8_t)(((acc << pad) | ((1ULL << pad) - 1ULL)) & 0xFFu);
    }
    return (int)pos;
}

int qpack_huffman_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_cap) {
    ensure_trie_built();
    int cur = 0;
    int rem_bits = 0;
    uint32_t rem_val = 0;
    size_t out_pos = 0;

    for (size_t i = 0; i < in_len; i++) {
        uint8_t byte = in[i];
        for (int b = 7; b >= 0; b--) {
            int bit = (byte >> b) & 1;
            int nxt = g_trie[cur].child[bit];
            if (nxt < 0) return -1; /* Invalid code or explicit EOS prefix */
            cur = nxt;
            rem_val = (rem_val << 1) | (uint32_t)bit;
            rem_bits++;

            if (g_trie[cur].sym >= 0) {
                if (out_pos >= out_cap) return -1;
                out[out_pos++] = (uint8_t)g_trie[cur].sym;
                cur = 0;
                rem_bits = 0;
                rem_val = 0;
            }
        }
    }

    /* RFC 7541 Sec 5.2: trailing padding must be <= 7 bits and strictly all 1s */
    if (rem_bits > 7) return -1;
    if (rem_bits > 0 && rem_val != ((1u << rem_bits) - 1u)) return -1;
    return (int)out_pos;
}
