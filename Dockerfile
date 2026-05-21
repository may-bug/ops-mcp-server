FROM golang:1.25-alpine AS builder

WORKDIR /build
COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o mcp-server .

FROM alpine:latest
COPY --from=builder /build/mcp-server /mcp-server
