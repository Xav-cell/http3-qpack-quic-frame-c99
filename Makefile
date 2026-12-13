CC      := gcc
CFLAGS  := -O3 -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Iinclude
LDFLAGS :=

SRC     := src/quic_wire.c src/qpack_huffman.c src/http3_qpack.c
BUILD   := build

.PHONY: all test asan bench clean

all: $(BUILD)/test_h3_quic $(BUILD)/bench_h3_quic

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/test_h3_quic: $(SRC) tests/test_h3_quic.c | $(BUILD)
	$(CC) $(CFLAGS) $(SRC) tests/test_h3_quic.c -o $@ $(LDFLAGS)

$(BUILD)/test_h3_quic_asan: $(SRC) tests/test_h3_quic.c | $(BUILD)
	$(CC) -O1 -g -std=c99 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -fsanitize=address,undefined -fno-omit-frame-pointer -Iinclude $(SRC) tests/test_h3_quic.c -o $@ $(LDFLAGS)

$(BUILD)/bench_h3_quic: $(SRC) bench/bench_h3_quic.c | $(BUILD)
	$(CC) $(CFLAGS) $(SRC) bench/bench_h3_quic.c -o $@ $(LDFLAGS)

test: $(BUILD)/test_h3_quic
	./$(BUILD)/test_h3_quic

asan: $(BUILD)/test_h3_quic_asan
	./$(BUILD)/test_h3_quic_asan

bench: $(BUILD)/bench_h3_quic
	python3 bench/plot_h3_quic_bench.py

clean:
	rm -rf $(BUILD)
