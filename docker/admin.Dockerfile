FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -o /out/admin ./cmd/admin

FROM alpine:3.20
RUN adduser -D -u 65532 securestack && apk add --no-cache ca-certificates
COPY --from=builder /out/admin /usr/local/bin/admin
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/admin"]
