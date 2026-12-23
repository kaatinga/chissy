package chissy

import (
	"fmt"
	"net/http"
)

const (
	altSvcHeaderFormat = `h3=":%[1]d"; ma=2592000; h3-29=":%[1]d"; ma=2592000`
	defaultHSTSHeader  = `max-age=31536000; includeSubDomains; preload`
)

// advertiseHTTP3 returns a middleware that sets the Alt-Svc header to advertise HTTP/3 (QUIC) support to clients.
// This header informs browsers and other clients that the server supports HTTP/3 (h3 and h3-29) on the given port,
// allowing them to upgrade future requests to use HTTP/3 for improved performance. The header is only set
// for requests that are not already using HTTP/3.
func advertiseHTTP3(port uint16) func(http.Handler) http.Handler {
	altSvcHeader := fmt.Sprintf(altSvcHeaderFormat, port)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 3 {
				w.Header().Set("Alt-Svc", altSvcHeader)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// advertiseHSTS returns a middleware that sets the Strict-Transport-Security (HSTS) header to the given value.
// This header instructs browsers to only use HTTPS for the domain. The header is only set for requests served over TLS.
func advertiseHSTS(hstsHeader string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS != nil {
				w.Header().Set("Strict-Transport-Security", hstsHeader)
			}
			next.ServeHTTP(w, r)
		})
	}
}
