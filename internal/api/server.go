package api

import (
	"log"
	"net/http"
	"time"

	"github.com/rs/zerolog"
)

// maxHeaderBytes bounds the request headers (forwarded headers are small).
const maxHeaderBytes = 32 << 10

// Timeouts configure an HTTP server.
type Timeouts struct {
	Read, Write, Idle time.Duration
}

// NewServer returns an HTTP server for h with the timeouts (the read timeout also bounds
// the headers, against slow clients) and a header size limit. Server errors (TLS,
// malformed requests) are logged at debug level.
func NewServer(h http.Handler, t Timeouts, logger zerolog.Logger) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadTimeout:       t.Read,
		ReadHeaderTimeout: t.Read,
		WriteTimeout:      t.Write,
		IdleTimeout:       t.Idle,
		MaxHeaderBytes:    maxHeaderBytes,
		ErrorLog:          log.New(debugWriter{logger}, "", 0),
	}
}

// debugWriter writes the http server's error log as debug lines.
type debugWriter struct {
	log zerolog.Logger
}

func (d debugWriter) Write(p []byte) (int, error) {
	d.log.Debug().Msg(string(p))
	return len(p), nil
}
