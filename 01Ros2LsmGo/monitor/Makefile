CLANG ?= clang
STRIP ?= llvm-strip
BPFTOOL ?= bpftool
BPF_HEADERS ?= /usr/src/linux-headers-$(shell uname -r)/tools/bpf/resolve_btfids/libbpf/include
CFLAGS ?= -O2 -g -I$(BPF_HEADERS)

.PHONY: generate build clean

generate: export BPF_CLANG := $(CLANG)
generate: export BPF_CFLAGS := $(CFLAGS)
generate:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
	go generate ./...

build: generate
	go build -o ros2-lsm-monitor

clean:
	rm -f bpf_bpfeb.go bpf_bpfel.go bpf_bpfeb.o bpf_bpfel.o vmlinux.h ros2-lsm-monitor
