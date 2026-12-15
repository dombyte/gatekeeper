FROM golang:1.27.5-alpine AS builder
WORKDIR /app
RUN apk --no-cache add ca-certificates tzdata \
    && mkdir -p /rootfs/etc/gatekeeper /rootfs/var/lib/gatekeeper \
    && chown -R 65532:65532 /rootfs/var/lib/gatekeeper

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-w -s" -o gatekeeper ./cmd/gatekeeper

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo
COPY --from=builder /rootfs/ /
COPY --from=builder /app/gatekeeper /usr/local/bin/gatekeeper
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD ["/usr/local/bin/gatekeeper", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/gatekeeper"]
CMD ["serve"]
