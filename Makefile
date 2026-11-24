# dnsfast - build
#
#   make              release build (-O2, hardening flags)
#   make DEBUG=1      -O0 -g3
#   make UBSAN=1      undefined-behaviour checks that trap (no runtime lib)
#   make NO_TLS=1     without OpenSSL (asn: ripestat source unavailable)
#   make test         unit tests + offline scenarios against the mock server
#   make bench        SIMD/asm kernel benchmark
#   make clean

CC      ?= cc
SRC     := $(wildcard src/*.c)
OBJ     := $(SRC:src/%.c=build/%.o)
LIBOBJ  := $(filter-out build/main.o,$(OBJ))

CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu11 -D_GNU_SOURCE -pthread -Wall -Wextra -Wno-unused-parameter \
           -Wshadow=local -Wformat=2 -fno-strict-aliasing \
           -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -MMD -MP
LDFLAGS += -pthread -pie -Wl,-z,relro,-z,now
LDLIBS  += -lm

ifeq ($(DEBUG),1)
CFLAGS  := $(filter-out -O2 -D_FORTIFY_SOURCE=2,$(CFLAGS)) -O0 -g3
endif
ifeq ($(UBSAN),1)
CFLAGS  += -fsanitize=undefined -fsanitize-undefined-trap-on-error
endif
ifeq ($(NO_TLS),1)
CFLAGS  += -DDNSFAST_NO_TLS
else
LDLIBS  += -lssl -lcrypto
endif

.PHONY: all clean test unit bench

all: dnsfast

dnsfast: $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

build/%.o: src/%.c | build
	$(CC) $(CFLAGS) -c -o $@ $<

build:
	@mkdir -p build

tests/unit: tests/unit.c $(LIBOBJ)
	$(CC) $(CFLAGS) -Isrc -o $@ $^ $(LDFLAGS) $(LDLIBS)

tests/mockdns: tests/mockdns.c
	$(CC) -O2 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -o $@ $<

tests/failinject.so: tests/failinject.c
	$(CC) -O2 -Wall -shared -fPIC -o $@ $< -ldl

unit: tests/unit
	@tests/unit

test: dnsfast tests/unit tests/mockdns tests/failinject.so
	@tests/unit
	@tests/scenarios.sh ./dnsfast

bench: dnsfast
	@./dnsfast bench

clean:
	rm -rf build dnsfast tests/unit tests/unit.d tests/mockdns tests/failinject.so

-include $(OBJ:.o=.d)
