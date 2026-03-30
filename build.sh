#!/bin/bash

export TARGETOS=linux
export TARGETARCH=amd64

mkdir -p ./out/ebpf


clang -target bpf -D__TARGET_ARCH_x86 -O2 -g -c ./ebpf/image_loader.c -o ./out/ebpf/image_loader.o
clang -target bpf -D__TARGET_ARCH_x86 -O2 -g -c ./ebpf/port_binding.c -o ./out/ebpf/port_binding.o

go mod download
CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o ./out/service .
