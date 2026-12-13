# http3-qpack-quic-frame-c99

Zero-dependency ISO C99 implementation of an **RFC 9000 QUIC Transport Frame/Varint Wire Codec**, **RFC 9114 HTTP/3 Frame Codec**, and **RFC 9204 HTTP/3 QPACK Header Compression Engine** — featuring the complete 99-entry QPACK Static Table, FIFO-evicting Dynamic Ring Table, Prefix-Integer codec, and full 256-symbol RFC 7541 Appendix B canonical Huffman codec.

![HTTP/3 QPACK & QUIC Wire Benchmarks](benchmarks/http3_qpack_quic_bench.png)

## Key Features

- **RFC 9000 QUIC Wire Layer (`include/quic_wire.h`, `src/quic_wire.c`)**:
  - Exact 1/2/4/8-byte QUIC variable-length integer codec (verified bit-exact against all RFC 9000 Appendix A.1 test vectors, including non-minimal decoding and 62-bit upper bound enforcement).
  - QUIC Long Header (`Initial`, `0-RTT`, `Handshake`, `Retry`) and Short Header (`1-RTT`) encoder/decoder with fixed-bit validation.
  - Core QUIC transport frame codec: `PADDING`, `PING`, `ACK` (`0x02`) & `ACK+ECN` (`0x03`) with gap/range decoding, `CRYPTO`, `STREAM` (`OFF`/`LEN`/`FIN` flags), `MAX_DATA`, `MAX_STREAM_DATA`, and `CONNECTION_CLOSE` (`0x1C`/`0x1D`).
- **RFC 7541 Canonical Huffman Codec (`include/qpack_huffman.h`, `src/qpack_huffman.c`)**:
  - Complete 256-symbol RFC 7541 Appendix B canonical table with lazy binary trie decoder.
  - Verified bit-exact against RFC 7541 Appendix C.4 vectors (`www.example.com`, `no-cache`, `custom-key`) with strict RFC 7541 Sec 5.2 EOS padding validation.
- **RFC 9204 QPACK & RFC 9114 HTTP/3 (`include/http3_qpack.h`, `src/http3_qpack.c`)**:
  - Complete 99-entry RFC 9204 Appendix A Static Table (`0..98`), RFC 9204 Prefix-Integer codec (`N = 1..8`), and fixed-slot Dynamic Ring Table with RFC 9204 Sec 3.2.1 byte accounting (`name + value + 32`) and FIFO eviction.
  - QPACK Field Section + Encoder Stream codec supporting `Static-Only`, `Static+Huffman`, and `Static+Dynamic+Huffman` modes, plus HTTP/3 `DATA`, `HEADERS`, and `SETTINGS` framing.

## Verified Build, Sanitizer & Benchmark Results

All builds, tests, adversarial fuzzing, and benchmarks were executed natively on Linux (`gcc 12.2.0`, `-O3 -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror`, zero warnings):

- **Release Test Suite (`make test`)**: **5 / 5 PASS** (all 4 RFC 9000 Appendix A.1 Varint vectors, QUIC Long/Short headers + all 7 core frames, RFC 7541 Huffman vectors + EOS padding rejection, HTTP/3 frames + dynamic QPACK FIFO eviction round-trip, and 5,000-case adversarial fuzzer).
- **ASan + UBSan Test Suite (`make asan`)**: **5 / 5 PASS** under `-fsanitize=address,undefined` (**0 memory leaks, 0 undefined behavior, 0 crashes across 5,000 adversarial inputs**).

### 1. RFC 9000 QUIC Varint & Frame Round-Trip Throughput

| Operation | Throughput (Encode + Decode) |
| :--- | ---: |
| QUIC Varint — 1-byte (`37`) | **92.04 M-ops/s** |
| QUIC Varint — 2-byte (`15293`) | **91.92 M-ops/s** |
| QUIC Varint — 4-byte (`494878333`) | **57.30 M-ops/s** |
| QUIC Varint — 8-byte (`151288809941952652`) | **32.74 M-ops/s** |
| QUIC `PING` Frame | **15.46 M-frames/s** |
| QUIC `STREAM` Frame (64 B) | **11.67 M-frames/s** |
| QUIC `CRYPTO` Frame (64 B) | **9.06 M-frames/s** |
| QUIC `ACK+ECN` Frame | **5.44 M-frames/s** |

### 2. RFC 9204 HTTP/3 QPACK Compression & Speed (1,000 REST/API Requests)

Raw HTTP/1.1 baseline: **403,932 bytes** (`403.9 B/request`).

| QPACK Mode | Total Wire Bytes | Compression Savings | Encode Speed | Decode Speed |
| :--- | ---: | ---: | ---: | ---: |
| Static-Only | 241,341 B | -40.25% | 70.2 MiB/s | 161.5 MiB/s |
| Static+Huffman | 189,004 B | -53.21% | **145.6 MiB/s** | 64.3 MiB/s |
| **Static+Dynamic+Huffman** | **41,171 B** | **-89.81%** | 22.9 MiB/s | **690.7 MiB/s** |

Dynamic table warm-up drops per-request wire size from **199 B** (request #1) to **56 B** (request #2) and **34–36 B** steady-state (**>11x smaller** than raw HTTP/1.1).

## Quick Start

```bash
make test    # Build & run 5/5 RFC vector, round-trip & 5,000-case fuzz tests
make asan    # Build & run 5/5 tests under AddressSanitizer + UndefinedBehaviorSanitizer
make bench   # Run QUIC/QPACK benchmarks & render benchmarks/http3_qpack_quic_bench.png
```

## Scope & Limitations

This repository implements the stateless/stateful wire-protocol codecs for QUIC (RFC 9000), HTTP/3 framing (RFC 9114), and QPACK (RFC 9204 + RFC 7541 Huffman). It does not include TLS 1.3 handshake/AEAD packet protection (RFC 9001) or a live UDP QUIC socket engine.
