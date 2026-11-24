# dnsfast - build
#
#   make                 release (-O2, FORTIFY_SOURCE=2, PIE, RELRO)   -> ./dnsfast
#   make trace           max debugging: -O1 -g3, frame pointers, ASan + UBSan
#                        (abort on first error), invariant checks, built-in
#                        tracing (--trace/--profile)       -> build-trace/dnsfast
#   make tsan            ThreadSanitizer + invariants + tracing -> build-tsan/
#   make prof            release speed + frame pointers + tracing, for perf
#                        and --profile                     -> build-prof/dnsfast
#   make debug           -O0 -g3 + invariant checks        -> build-debug/
#   make ubsan           UBSan in trap mode (no runtime library needed)
#   make gprof           -pg instrumentation (gprof build-gprof/dnsfast gmon.out)
#   make NO_TLS=1 ...    without OpenSSL (asn: whois sources only)
#
#   make test            unit tests + scenarios for the selected BUILD
#   make check-all       test in release, trace, tsan and ubsan, one after another
#   make bench           SIMD/asm kernel benchmark
#   make profile         perf record of a /16 sweep against the mock (tests/profile.sh)
#   make clean

CC      ?= cc
BUILD   ?= release
SRC     := $(wildcard src/*.c)

BASE    := -std=gnu11 -D_GNU_SOURCE -pthread -Wall -Wextra -Wno-unused-parameter \
           -Wshadow=local -Wformat=2 -fno-strict-aliasing -MMD -MP
LDBASE  := -pthread -Wl,-z,relro,-z,now
PIE     := -fPIE
LDPIE   := -pie
FP      := -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer

ifeq ($(BUILD),release)
BDIR    := build
MODE    := -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2
else ifeq ($(BUILD),trace)
BDIR    := build-trace
MODE    := -O1 -g3 $(FP) -fno-optimize-sibling-calls -fstack-protector-strong \
           -fsanitize=address,undefined -fsanitize-address-use-after-scope \
           -fno-sanitize-recover=all -DDNSFAST_DEBUG -DDNSFAST_TRACE
LDMODE  := -fsanitize=address,undefined
# GCC 11's ASan runtime crashes at random (SEGV in libasan, "nested bug")
# when a PIE executable lands at a high-entropy ASLR address, as on this
# kernel: 5 of 20 runs of a 5-line test program. Non-PIE is unaffected.
PIE     := -fno-pie
LDPIE   := -no-pie
else ifeq ($(BUILD),tsan)
BDIR    := build-tsan
MODE    := -O1 -g3 $(FP) -fsanitize=thread -DDNSFAST_DEBUG -DDNSFAST_TRACE
LDMODE  := -fsanitize=thread
PIE     := -fno-pie
LDPIE   := -no-pie
# GCC 11's TSan also expects the classic 47-bit layout ("unexpected memory
# mapping" with high-entropy ASLR); tests run it with ASLR off per process.
RUN     := setarch $(shell uname -m) -R
else ifeq ($(BUILD),prof)
BDIR    := build-prof
MODE    := -O2 -g3 $(FP) -fstack-protector-strong -D_FORTIFY_SOURCE=2 -DDNSFAST_TRACE
else ifeq ($(BUILD),debug)
BDIR    := build-debug
MODE    := -O0 -g3 $(FP) -fstack-protector-strong -DDNSFAST_DEBUG
else ifeq ($(BUILD),ubsan)
BDIR    := build-ubsan
MODE    := -O2 -g $(FP) -fsanitize=undefined -fsanitize-undefined-trap-on-error \
           -DDNSFAST_DEBUG
else ifeq ($(BUILD),gprof)
BDIR    := build-gprof
MODE    := -O2 -g -pg $(FP)
LDMODE  := -pg
else
$(error BUILD must be release, trace, tsan, prof, debug, ubsan or gprof)
endif

CFLAGS  ?=
CFLAGS  += $(BASE) $(PIE) $(MODE)
LDFLAGS += $(LDBASE) $(LDPIE) $(LDMODE)
LDLIBS  += -lm
ifeq ($(NO_TLS),1)
CFLAGS  += -DDNSFAST_NO_TLS
else
LDLIBS  += -lssl -lcrypto
endif

OBJ     := $(SRC:src/%.c=$(BDIR)/%.o)
LIBOBJ  := $(filter-out $(BDIR)/main.o,$(OBJ))
BIN     := $(BDIR)/dnsfast

# sanitizer runtime defaults (only read by sanitizer builds). LeakSanitizer
# stops the world through ptrace; with Yama ptrace_scope >= 2 (this VM: 3)
# that is forbidden and LSan dies, so leak checking is switched off there.
PTRACE_SCOPE := $(shell cat /proc/sys/kernel/yama/ptrace_scope 2>/dev/null || echo 0)
LSAN         := $(if $(filter 2 3,$(PTRACE_SCOPE)),0,1)
export ASAN_OPTIONS  ?= detect_leaks=$(LSAN):abort_on_error=1:strict_string_checks=1:detect_stack_use_after_return=1:check_initialization_order=1
export UBSAN_OPTIONS ?= print_stacktrace=1:halt_on_error=1
export TSAN_OPTIONS  ?= halt_on_error=1:second_deadlock_stack=1:history_size=4

.PHONY: all clean test unit bench check-all profile trace tsan prof debug ubsan gprof

all: $(BIN)
ifeq ($(BUILD),release)
	@cp -f $(BIN) dnsfast
endif

trace tsan prof debug ubsan gprof:
	@$(MAKE) --no-print-directory BUILD=$@

$(BIN): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BDIR)/%.o: src/%.c | $(BDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BDIR):
	@mkdir -p $@

$(BDIR)/unit: tests/unit.c $(LIBOBJ)
	$(CC) $(CFLAGS) -Isrc -o $@ $^ $(LDFLAGS) $(LDLIBS)

tests/mockdns: tests/mockdns.c
	$(CC) -O2 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -o $@ $<

tests/failinject.so: tests/failinject.c
	$(CC) -O2 -Wall -shared -fPIC -o $@ $< -ldl

unit: $(BDIR)/unit
	@$(RUN) $(BDIR)/unit

test: all $(BDIR)/unit tests/mockdns tests/failinject.so
	@echo "== BUILD=$(BUILD)"
	@$(RUN) $(BDIR)/unit
	@WRAP="$(RUN)" tests/scenarios.sh $(BIN)

check-all:
	@for b in release trace tsan ubsan; do \
		$(MAKE) --no-print-directory BUILD=$$b test || exit 1; done

bench: all
	@$(BIN) bench

profile: tests/mockdns
	@$(MAKE) --no-print-directory BUILD=prof
	@tests/profile.sh build-prof/dnsfast

clean:
	rm -rf build build-trace build-tsan build-prof build-debug build-ubsan \
	       build-gprof dnsfast tests/unit tests/unit.d tests/mockdns \
	       tests/failinject.so gmon.out

-include $(OBJ:.o=.d)
