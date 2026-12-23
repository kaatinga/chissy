package chissy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

var (
	validConfig = Config{
		Port:              8089,
		ReadTimeout:       1 * time.Minute,
		ReadHeaderTimeout: 15 * time.Second,
		WriteTimeout:      1 * time.Minute,
	}
)

func TestServer_newHTTP1And2Server(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		ctx := context.Background()
		server := NewServer(ctx, validConfig)
		router := chi.NewRouter()

		server.newHTTP1And2Server(router)

		srv := server.http1And2Server
		if !strings.Contains(srv.Addr, fmt.Sprintf(":%d", validConfig.Port)) {
			t.Error("incorrect http port")
		}

		if srv.ReadTimeout != validConfig.ReadTimeout {
			t.Error("invalid read timeout")
		}

		if srv.WriteTimeout != validConfig.WriteTimeout {
			t.Error("invalid write timeout")
		}

		if srv.ReadHeaderTimeout != validConfig.ReadHeaderTimeout {
			t.Error("invalid read header timeout")
		}
	})
}

func TestNewServer_timeouts(t *testing.T) {
	tests := []struct {
		name   string
		config Config
		// Read, read header, write and idle timeouts.
		want [4]time.Duration
	}{
		{
			name:   "defaults",
			config: Config{Port: 8080},
			want:   [4]time.Duration{time.Minute, 15 * time.Second, time.Minute, time.Minute},
		},
		{
			name: "explicit values",
			config: Config{
				ReadTimeout: 1 * time.Second, ReadHeaderTimeout: 2 * time.Second,
				WriteTimeout: 3 * time.Second, IdleTimeout: 4 * time.Second,
			},
			want: [4]time.Duration{1 * time.Second, 2 * time.Second, 3 * time.Second, 4 * time.Second},
		},
		{
			name:   "short read timeout bounds the header and idle defaults",
			config: Config{ReadTimeout: 5 * time.Second},
			want:   [4]time.Duration{5 * time.Second, 5 * time.Second, time.Minute, 5 * time.Second},
		},
		{
			name:   "negative values disable timeouts",
			config: Config{ReadTimeout: -1, WriteTimeout: -1},
			want:   [4]time.Duration{-1, 15 * time.Second, -1, time.Minute},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewServer(context.Background(), tt.config)
			server.newHTTP1And2Server(chi.NewRouter())
			srv := server.http1And2Server

			got := [4]time.Duration{srv.ReadTimeout, srv.ReadHeaderTimeout, srv.WriteTimeout, srv.IdleTimeout}
			if got != tt.want {
				t.Errorf("timeouts = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestServer_getDomainsPlusWWWDomains(t *testing.T) {
	tests := []struct {
		name           string
		config         Config
		wantWithWWW    []string
		wantWithoutWWW []string
	}{
		{
			name:           "single domain",
			config:         Config{SSL: SSL{DomainList: []string{"yandex.ru"}}},
			wantWithWWW:    []string{"yandex.ru", "www.yandex.ru"},
			wantWithoutWWW: []string{"yandex.ru"},
		},
		{
			name:           "multiple domains",
			config:         Config{SSL: SSL{DomainList: []string{"yandex.ru", "google.com"}}},
			wantWithWWW:    []string{"yandex.ru", "www.yandex.ru", "google.com", "www.google.com"},
			wantWithoutWWW: []string{"yandex.ru", "google.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			server := NewServer(ctx, tt.config)

			got := server.getDomainsPlusWWWDomains()
			if !reflect.DeepEqual(got, tt.wantWithWWW) {
				t.Errorf("getDomainsPlusWWWDomains() = %v, want %v", got, tt.wantWithWWW)
			}

			if !reflect.DeepEqual(server.config.SSL.DomainList, tt.wantWithoutWWW) {
				t.Errorf("server.config.SSL.DomainList = %v, want %v", server.config.SSL.DomainList, tt.wantWithoutWWW)
			}
		})
	}
}

func TestServer_Launch(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		config := validConfig
		config.Port = freeTCPPort(t)

		ctx, cancel := context.WithCancel(context.Background())
		server := NewServer(ctx, config)
		launchDone := make(chan error, 1)

		go func() {
			launchDone <- server.Launch(func(r *chi.Mux) {
				r.Get("/", func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				})
			})
		}()

		resp := waitForHTTPResponse(t, fmt.Sprintf("http://localhost:%d/", config.Port))

		if resp.StatusCode != http.StatusOK {
			t.Errorf("expected status OK, got %v", resp.Status)
		}
		if err := resp.Body.Close(); err != nil {
			t.Errorf("failed to close response body: %v", err)
		}

		cancel()
		select {
		case err := <-launchDone:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Launch() error = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Launch() did not return after context cancellation")
		}
	})
}

func TestServer_newHTTP1And2TLSConfig(t *testing.T) {
	server := NewServer(context.Background(), validConfig)
	certManager := &autocert.Manager{}

	tlsConfig := server.newHTTP1And2TLSConfig(certManager)

	if tlsConfig.MinVersion != server.minTLSVersion {
		t.Errorf("MinVersion = %d, want %d", tlsConfig.MinVersion, server.minTLSVersion)
	}
	for _, protocol := range []string{nextProtoH2, "http/1.1", acme.ALPNProto} {
		if !containsString(tlsConfig.NextProtos, protocol) {
			t.Errorf("NextProtos = %v, want protocol %q", tlsConfig.NextProtos, protocol)
		}
	}
}

func TestServer_newRouterProductionHeaders(t *testing.T) {
	tests := []struct {
		name            string
		productionMode  bool
		http3Enabled    bool
		wantHSTS        bool
		wantHTTP3Header bool
	}{
		{
			name:           "production without HTTP3",
			productionMode: true,
			wantHSTS:       true,
		},
		{
			name:            "production with HTTP3",
			productionMode:  true,
			http3Enabled:    true,
			wantHSTS:        true,
			wantHTTP3Header: true,
		},
		{
			name: "local HTTP",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewServer(context.Background(), Config{ProductionMode: tt.productionMode})
			server.http3Enabled = tt.http3Enabled
			router := server.newRouter(func(r *chi.Mux) {
				r.Get("/", func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusNoContent)
				})
			})

			req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			if got := rec.Header().Get("Strict-Transport-Security"); (got != "") != tt.wantHSTS {
				t.Errorf("Strict-Transport-Security = %q, want header present = %t", got, tt.wantHSTS)
			}
			if got := rec.Header().Get("Alt-Svc"); (got != "") != tt.wantHTTP3Header {
				t.Errorf("Alt-Svc = %q, want header present = %t", got, tt.wantHTTP3Header)
			}
		})
	}
}

func TestWithHSTS(t *testing.T) {
	tests := []struct {
		name string
		opts []ServerOption
		want []string
	}{
		{name: "default", want: []string{"max-age=31536000; includeSubDomains; preload"}},
		{name: "custom", opts: []ServerOption{WithHSTS("max-age=60")}, want: []string{"max-age=60"}},
		{name: "disabled", opts: []ServerOption{WithHSTS("")}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewServer(context.Background(), Config{ProductionMode: true}, tt.opts...)
			router := server.newRouter(func(r *chi.Mux) {
				r.Get("/", func(http.ResponseWriter, *http.Request) {})
			})

			rec := serve(router, http.MethodGet, "https://example.com/")
			if got := rec.Header().Values("Strict-Transport-Security"); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Strict-Transport-Security = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestServer_HTTP3FollowsPort(t *testing.T) {
	// The test server only provides a self-signed certificate and a client pool that trusts it.
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	defer certSource.Close()
	clientTLS := certSource.Client().Transport.(*http.Transport).TLSClientConfig

	config := validConfig
	config.ProductionMode = true
	config.Port = freeUDPPort(t)
	server := NewServer(context.Background(), config, WithHTTP3())
	router := server.newRouter(func(r *chi.Mux) {
		r.Get("/", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		})
	})

	altSvc := serve(router, http.MethodGet, "https://example.com/").Header().Get("Alt-Svc")
	if want := fmt.Sprintf(`h3=":%d"; `, config.Port); !strings.HasPrefix(altSvc, want) {
		t.Errorf("Alt-Svc = %q, want prefix %q", altSvc, want)
	}

	server.newHTTP3Server(router)
	server.http3Server.TLSConfig = &tls.Config{Certificates: certSource.TLS.Certificates}
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- server.http3Server.ListenAndServe()
	}()

	transport := &http3.Transport{TLSClientConfig: &tls.Config{RootCAs: clientTLS.RootCAs}}
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("https://127.0.0.1:%d/", config.Port))
	if err != nil {
		t.Fatalf("HTTP/3 request failed: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Errorf("failed to close response body: %v", err)
	}
	if resp.ProtoMajor != 3 || resp.StatusCode != http.StatusNoContent {
		t.Errorf("got %s %s, want HTTP/3 with status 204", resp.Proto, resp.Status)
	}

	if err := transport.Close(); err != nil {
		t.Errorf("failed to close transport: %v", err)
	}
	if err := server.http3Server.Close(); err != nil {
		t.Errorf("failed to close HTTP/3 server: %v", err)
	}
	if err := <-serveDone; !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("ListenAndServe() error = %v, want http.ErrServerClosed", err)
	}
}

func TestServer_newHTTP3Server(t *testing.T) {
	t.Run("valid config", func(t *testing.T) {
		ctx := context.Background()
		server := NewServer(ctx, validConfig)
		router := chi.NewRouter()

		server.newHTTP3Server(router)

		if server.http3Server == nil {
			t.Error("HTTP3 server was not initialized")
		}

		if server.http3Server.Handler != router {
			t.Error("incorrect router set for HTTP3 server")
		}

		if server.http3Server.QUICConfig == nil {
			t.Error("QUIC config was not initialized")
		}

		// Check QUIC configuration
		config := server.http3Server.QUICConfig
		if config.MaxIncomingStreams != 1000 {
			t.Errorf("expected MaxIncomingStreams to be 1000, got %d", config.MaxIncomingStreams)
		}
		if config.MaxIncomingUniStreams != 1000 {
			t.Errorf("expected MaxIncomingUniStreams to be 1000, got %d", config.MaxIncomingUniStreams)
		}
		if config.MaxConnectionReceiveWindow != 15*1024*1024 {
			t.Errorf("expected MaxConnectionReceiveWindow to be 15MB, got %d", config.MaxConnectionReceiveWindow)
		}
		if config.MaxStreamReceiveWindow != 6*1024*1024 {
			t.Errorf("expected MaxStreamReceiveWindow to be 6MB, got %d", config.MaxStreamReceiveWindow)
		}
		if config.InitialStreamReceiveWindow != 512*1024 {
			t.Errorf("expected InitialStreamReceiveWindow to be 512KB, got %d", config.InitialStreamReceiveWindow)
		}
		if config.MaxIdleTimeout != 30*time.Second {
			t.Errorf("expected MaxIdleTimeout to be 30s, got %v", config.MaxIdleTimeout)
		}
		if config.HandshakeIdleTimeout != 10*time.Second {
			t.Errorf("expected HandshakeIdleTimeout to be 10s, got %v", config.HandshakeIdleTimeout)
		}
		if config.DisablePathMTUDiscovery {
			t.Error("expected DisablePathMTUDiscovery to be false")
		}
	})
}

func TestServer_shutdownClosesRedirectServer(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	listenerAddress := listener.Addr().String()

	redirectServer := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	server := NewServer(context.Background(), validConfig)
	server.httpRedirectServer = redirectServer

	serveDone := make(chan error, 1)
	go func() {
		serveDone <- redirectServer.Serve(listener)
	}()

	resp := waitForHTTPResponse(t, "http://"+listenerAddress)
	if err := resp.Body.Close(); err != nil {
		t.Errorf("failed to close response body: %v", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeOutDuration)
	defer cancel()
	if err := server.shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown() error = %v", err)
	}

	select {
	case err := <-serveDone:
		if !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve() error = %v, want http.ErrServerClosed", err)
		}
	case <-time.After(time.Second):
		t.Fatal("redirect server did not stop")
	}

	reopenedListener, err := net.Listen("tcp", listenerAddress)
	if err != nil {
		t.Fatalf("redirect listener address was not released: %v", err)
	}
	if err := reopenedListener.Close(); err != nil {
		t.Errorf("failed to close reopened listener: %v", err)
	}
}

func TestServer_redirectToHTTPS(t *testing.T) {
	tests := []struct {
		name         string
		requestHost  string
		wantStatus   int
		wantLocation string
	}{
		{
			name:         "apex domain",
			requestHost:  "example.com",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/path?key=value",
		},
		{
			name:         "www uses apex domain",
			requestHost:  "www.example.com",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/path?key=value",
		},
		{
			name:         "host with port",
			requestHost:  "example.com:80",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/path?key=value",
		},
		{
			name:         "case insensitive host with trailing dot",
			requestHost:  "EXAMPLE.COM.:80",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/path?key=value",
		},
		{
			name:         "second configured domain",
			requestHost:  "test.com",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://test.com/path?key=value",
		},
		{
			name:        "unknown domain",
			requestHost: "unknown.example",
			wantStatus:  http.StatusMisdirectedRequest,
		},
		{
			name:        "substring domain",
			requestHost: "notexample.com",
			wantStatus:  http.StatusMisdirectedRequest,
		},
		{
			name:        "invalid port",
			requestHost: "example.com:http",
			wantStatus:  http.StatusMisdirectedRequest,
		},
		{
			name:        "malformed host",
			requestHost: "example.com/path",
			wantStatus:  http.StatusMisdirectedRequest,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := NewServer(context.Background(), Config{
				SSL: SSL{
					DomainList: []string{"www.example.com", "example.com", "test.com"},
				},
			})
			handler := server.redirectToHTTPS()

			req := httptest.NewRequest(http.MethodGet, "/path?key=value", nil)
			req.Host = tt.requestHost
			rec := httptest.NewRecorder()

			handler.ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if location := rec.Header().Get("Location"); location != tt.wantLocation {
				t.Errorf("Location = %q, want %q", location, tt.wantLocation)
			}
		})
	}
}

func TestServer_redirectToHTTPS_requestTarget(t *testing.T) {
	tests := []struct {
		name         string
		target       string
		wantStatus   int
		wantLocation string
	}{
		{
			name:         "origin form",
			target:       "/a%2Fb?key=value",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/a%2Fb?key=value",
		},
		{
			name:         "absolute form",
			target:       "http://example.com/path?key=value",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/path?key=value",
		},
		{
			name:         "absolute form without path",
			target:       "http://example.com",
			wantStatus:   http.StatusPermanentRedirect,
			wantLocation: "https://example.com/",
		},
		{
			name:       "opaque URL",
			target:     "http:.evil.example",
			wantStatus: http.StatusBadRequest,
		},
	}

	server := NewServer(context.Background(), Config{SSL: SSL{DomainList: []string{"example.com"}}})
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Parse the raw request the way net/http does, to get a real RequestURI.
			raw := "GET " + tt.target + " HTTP/1.1\r\nHost: example.com\r\n\r\n"
			req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			server.redirectToHTTPS().ServeHTTP(rec, req)

			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
			if got := rec.Header().Get("Location"); got != tt.wantLocation {
				t.Errorf("Location = %q, want %q", got, tt.wantLocation)
			}
		})
	}
}

func TestServer_metricsServer(t *testing.T) {
	t.Run("starts in development mode", func(t *testing.T) {
		config := validConfig
		config.Port = freeTCPPort(t)
		metricsAddr := fmt.Sprintf("127.0.0.1:%d", freeTCPPort(t))

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		server := NewServer(ctx, config, WithMetricsServerAddr(metricsAddr))
		launchDone := make(chan error, 1)
		go func() {
			launchDone <- server.Launch(func(*chi.Mux) {})
		}()

		resp := waitForHTTPResponse(t, "http://"+metricsAddr+"/metrics")
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Errorf("failed to read metrics: %v", err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Errorf("failed to close response body: %v", err)
		}
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "go_goroutines") {
			t.Errorf("unexpected metrics response %s: %.200s", resp.Status, body)
		}

		cancel()
		select {
		case err := <-launchDone:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Launch() error = %v, want context.Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Launch() did not return after context cancellation")
		}
		if _, err := net.DialTimeout("tcp", metricsAddr, time.Second); err == nil {
			t.Error("metrics server still accepts connections after shutdown")
		}
	})

	t.Run("listen failure stops Launch", func(t *testing.T) {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = listener.Close() }()

		config := validConfig
		config.Port = freeTCPPort(t)
		server := NewServer(context.Background(), config, WithMetricsServerAddr(listener.Addr().String()))
		if err := server.Launch(func(*chi.Mux) {}); err == nil || !strings.Contains(err.Error(), "metrics server failed") {
			t.Errorf("Launch() error = %v, want a metrics server failure", err)
		}
	})

	t.Run("port option binds all interfaces", func(t *testing.T) {
		server := NewServer(context.Background(), validConfig, WithMetricsServer(9090))
		server.newMetricsServer()
		if got, want := server.metricsServer.Addr, ":9090"; got != want {
			t.Errorf("Addr = %q, want %q", got, want)
		}
	})
}

func freeTCPPort(t *testing.T) uint16 {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate TCP port: %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("failed to release allocated TCP port: %v", err)
	}

	return uint16(port)
}

func freeUDPPort(t *testing.T) uint16 {
	t.Helper()

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate UDP port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	if err := conn.Close(); err != nil {
		t.Fatalf("failed to release allocated UDP port: %v", err)
	}

	return uint16(port)
}

func waitForHTTPResponse(t *testing.T, url string) *http.Response {
	t.Helper()

	client := &http.Client{Timeout: 100 * time.Millisecond}
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := client.Get(url)
		if err == nil {
			return resp
		}
		if time.Now().After(deadline) {
			t.Fatalf("server at %s did not become ready: %v", url, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
