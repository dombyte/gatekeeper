FROM golang:1.27.0-alpine AS builder
WORKDIR /app
RUN apk --no-cache add ca-certificates tzdata

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build \
    -ldflags="-w -s -X main.Version=dev -X main.Commit=dev -X main.BuildDate=dev -X main.GoVersion=dev" \
    -a \
    -installsuffix cgo \
    -o gatekeeper ./cmd/gatekeeper


FROM scratch
WORKDIR /app
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /app/gatekeeper /app
ENTRYPOINT ["/app/gatekeeper"]
