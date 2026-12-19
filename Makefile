CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -D_DEFAULT_SOURCE -Iinclude
LDFLAGS :=

TARGET := scanner_reseau
SRC := $(wildcard src/*.c)
OBJ := $(SRC:.c=.o)

TEST_SRC := tests/test_utils.c src/utils.c
TEST_BIN := tests/test_utils

.PHONY: all clean run test

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TEST_BIN): $(TEST_SRC)
	$(CC) $(CFLAGS) -o $@ $(TEST_SRC) $(LDFLAGS)

test: $(TEST_BIN)
	./$(TEST_BIN)

clean:
	rm -f $(OBJ) $(TARGET) $(TEST_BIN)

run: $(TARGET)
	./$(TARGET) --help
