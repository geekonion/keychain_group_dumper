# Build settings recovered from the original Mach-O image:
#   x86_64, LC_VERSION_MIN_MACOSX 10.11 / SDK 10.11, unoptimized (-O0).

CC      ?= clang
CFLAGS  ?= -O0 -Wall -arch x86_64 -arch arm64 -mmacosx-version-min=12.0
TARGET  ?= keychain_group_dumper
SRC      = keychain_group_dumper.c

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $(SRC)

clean:
	rm -f $(TARGET)

.PHONY: all clean
