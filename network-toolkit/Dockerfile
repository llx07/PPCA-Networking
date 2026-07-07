FROM golang:1.22 AS build

WORKDIR /src
COPY . .
RUN go build -o /out/ping ./ping

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        dnsutils \
        iputils-ping \
        traceroute \
    && rm -rf /var/lib/apt/lists/*

COPY --from=build /out/ping /usr/local/bin/go-ping

WORKDIR /work
