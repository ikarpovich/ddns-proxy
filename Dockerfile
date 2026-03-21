FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /out/ddns-proxy ./cmd/ddns-proxy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/ddns-proxy /ddns-proxy
EXPOSE 8080
ENTRYPOINT ["/ddns-proxy"]
