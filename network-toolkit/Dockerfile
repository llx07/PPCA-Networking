FROM golang:1.22 AS build

WORKDIR /src
COPY . .
RUN go build -o /out/ping ./ping

FROM debian:bookworm-slim

COPY --from=build /out/ping /usr/local/bin/go-ping

WORKDIR /work