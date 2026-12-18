CC := gcc
CFLAGS := -std=c11 -Wall -Wextra -Wpedantic -D_DEFAULT_SOURCE -Iinclude
LDFLAGS :=

TARGET := scanner_reseau
SRC := $(wildcard src/*.c)
OBJ := $(SRC:.c=.o)

.PHONY: all clean run

all: $(TARGET)

$(TARGET): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

src/%.o: src/%.c
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJ) $(TARGET)

run: $(TARGET)
	./$(TARGET) --help
