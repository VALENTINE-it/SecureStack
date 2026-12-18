FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/worker ./cmd/worker

FROM alpine:3.20
RUN adduser -D -u 65532 securestack && apk add --no-cache ca-certificates git \
    && mkdir -p /var/lib/securestack/blobs /tmp/scans && chown -R 65532:65532 /var/lib/securestack /tmp/scans && chmod 700 /var/lib/securestack/blobs /tmp/scans
ENV TMPDIR=/tmp/scans
COPY --from=builder /out/worker /usr/local/bin/worker
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/worker"]
