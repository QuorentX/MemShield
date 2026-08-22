# Optional libbpf build (reference). Phase 6 runtime uses Python BCC via the API.

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
ARCH ?= $(shell uname -m | sed 's/x86_64/x86/' | sed 's/aarch64/arm64/')

process_monitor.bpf.o: process_monitor.bpf.c
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -c $< -o $@

clean:
	rm -f *.bpf.o

.PHONY: clean
