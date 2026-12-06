# dnsfast - build
#
#   make                 release (-O3 + LTO, FORTIFY_SOURCE=2, PIE, RELRO) -> ./dnsfast
#   make pgo             release + profile-guided optimisation (trained on
#                        the mock, ~25 % faster user-space path)  -> ./dnsfast
#   make install         copy to $(PREFIX)/bin (default ~/.local)
#   make NATIVE=1 ...    add -march=native (not portable, measured no gain)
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
#   make bench           SIMD/asm kernels + single-thread pipeline benchmark
#   make fuzz            fuzz all parsers under ASan+UBSan (FUZZ_SECS=60)
#   make cli-fuzz        random command lines against the ASan build (CLI_N=1000)
#   make chaos           damaged replies, random files and argv (ASan; CHAOS_ROUNDS=40)
#   make memcheck        unit + scenarios under Valgrind (leaks, fds, uninitialised)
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

# release: -O3 + LTO measured 12-17 % faster than -O2 on the user-space path
# (bench pipeline); -march=native gained nothing (the hot kernels already
# dispatch at run time) and is only used with NATIVE=1.
ifeq ($(BUILD),release)
BDIR    := build
MODE    := -O3 -g -flto=auto -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDMODE  := -flto=auto -O3
else ifeq ($(BUILD),pgo-gen)
BDIR    := build-pgo
MODE    := -O3 -g -flto=auto -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
           -fprofile-generate -fprofile-update=atomic -fprofile-dir=$(CURDIR)/build-pgo/data
LDMODE  := -flto=auto -O3 -fprofile-generate -fprofile-update=atomic
else ifeq ($(BUILD),pgo)
BDIR    := build-pgo
MODE    := -O3 -g -flto=auto -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
           -fprofile-use -fprofile-partial-training -Wno-missing-profile \
           -fprofile-dir=$(CURDIR)/build-pgo/data
LDMODE  := -flto=auto -O3 -fprofile-use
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
else ifeq ($(BUILD),memcheck)
# for Valgrind (tests/memcheck.sh): no sanitizer runtime, invariants on;
# ASan and Valgrind cannot share a process, and LSan cannot run on this VM
BDIR    := build-memcheck
MODE    := -O1 -g3 $(FP) -DDNSFAST_DEBUG
else ifeq ($(BUILD),cov)
# line/branch coverage (make coverage): gcov data in build-cov
BDIR    := build-cov
MODE    := -O0 -g --coverage -fprofile-update=atomic -DDNSFAST_DEBUG
LDMODE  := --coverage
else ifeq ($(BUILD),gprof)
BDIR    := build-gprof
MODE    := -O2 -g -pg $(FP)
LDMODE  := -pg
else
$(error BUILD must be release, pgo, trace, tsan, prof, debug, ubsan, memcheck, cov or gprof)
endif
ifeq ($(NATIVE),1)
MODE    += -march=native
endif

CFLAGS  ?=
CFLAGS  += $(BASE) $(PIE) $(MODE) -DDNSFAST_BUILD='"$(BUILD)"'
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

.DEFAULT_GOAL := all
.PHONY: all clean test unit bench check-all profile trace tsan prof debug ubsan gprof fuzz pgo install cli-fuzz chaos memcheck


FUZZ_SECS ?= 60

all: $(BIN)
ifneq ($(filter release pgo,$(BUILD)),)
	@cp -f $(BIN) dnsfast
endif

trace tsan prof debug ubsan gprof:
	@$(MAKE) --no-print-directory BUILD=$@

PREFIX  ?= $(HOME)/.local
install: all
	install -D -m 0755 $(BIN) $(DESTDIR)$(PREFIX)/bin/dnsfast

$(BIN): $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BDIR)/%.o: src/%.c | $(BDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BDIR):
	@mkdir -p $@

$(BDIR)/unit: tests/unit.c $(LIBOBJ)
	$(CC) $(CFLAGS) -Isrc -o $@ $^ $(LDFLAGS) $(LDLIBS)

$(BDIR)/fuzz: tests/fuzz.c $(LIBOBJ)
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
	@$(BIN) bench pipeline

# parsers under ASan+UBSan for FUZZ_SECS seconds (default 60)
fuzz:
	@$(MAKE) --no-print-directory BUILD=trace build-trace/fuzz
	@build-trace/fuzz $(FUZZ_SECS)

CLI_N ?= 1000
CHAOS_ROUNDS ?= 40
cli-fuzz: tests/mockdns
	@$(MAKE) --no-print-directory BUILD=trace build-trace/dnsfast
	@python3 -I tests/clifuzz.py build-trace/dnsfast -n $(CLI_N)

chaos: tests/mockdns
	@$(MAKE) --no-print-directory BUILD=trace build-trace/dnsfast
	@tests/chaos.sh build-trace/dnsfast $(CHAOS_ROUNDS)

memcheck: tests/mockdns tests/failinject.so
	@$(MAKE) --no-print-directory BUILD=memcheck build-memcheck/dnsfast build-memcheck/unit
	@tests/memcheck.sh unit scenarios

# profile-guided build: instrumented binary, training run against the mock
# (tests/pgo-train.sh), then the final -fprofile-use build -> ./dnsfast
pgo: tests/mockdns
	@rm -rf build-pgo
	@$(MAKE) --no-print-directory BUILD=pgo-gen build-pgo/dnsfast
	@tests/pgo-train.sh build-pgo/dnsfast
	@rm -f build-pgo/*.o build-pgo/dnsfast
	@$(MAKE) --no-print-directory BUILD=pgo all
	@echo "pgo: ./dnsfast is the profile-guided build"

profile: tests/mockdns
	@$(MAKE) --no-print-directory BUILD=prof
	@tests/profile.sh build-prof/dnsfast

clean:
	rm -rf build build-trace build-tsan build-prof build-debug build-ubsan \
	       build-gprof build-pgo dnsfast tests/unit tests/unit.d tests/mockdns \
	       tests/failinject.so gmon.out

-include $(OBJ:.o=.d)
