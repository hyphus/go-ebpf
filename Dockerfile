# syntax=docker/dockerfile:1

FROM --platform=linux/amd64 golang:1.24-trixie AS build

RUN apt-get update && apt-get install -y \
	bpftool \
	clang \
	gcc \
	libbpf-dev \
	llvm \
	libc6-dev \
	linux-headers-generic \
	make \
	&& rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY . .

RUN go mod download

RUN ./build.sh

FROM gcr.io/distroless/base-debian12:latest
# FROM gcr.io/distroless/base-debian12:debug

COPY --from=build /src/out/ /app/

WORKDIR /app

ENTRYPOINT ["/app/service", "--verbose"]
