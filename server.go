package chissy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	faststrconv "github.com/kaatinga/strconv"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/sync/errgroup"
)

const (
	timeOutDuration = 5 * time.Second
	nextProtoH3     = "h3"
	nextProtoH3_29  = "h3-29"
	nextProtoH2     = "h2"
)

// Timeouts applied by NewServer to the Config fields left at zero.
const (
	defaultReadTimeout       = time.Minute
	defaultReadHeaderTimeout = 15 * time.Second
	defaultWriteTimeout      = time.Minute
	defaultIdleTimeout       = time.Minute
)

// SetUpHandlers is a function type that defines how to configure HTTP routes and middleware
// for the server. It receives a chi.Mux router instance to set up the routing configuration.
type SetUpHandlers func(r *chi.Mux)

// Config represents the HTTP server configuration settings.
// It supports both production and development environments with SSL configuration.
//
// Chissy does not read environment variables itself. The env, default and validate struct tags
// are there for the configuration loader of the application.
//
// NewServer replaces zero timeouts with defaults: 1 minute for ReadTimeout and WriteTimeout,
// 15 seconds for ReadHeaderTimeout (or ReadTimeout if that is shorter), and ReadTimeout for
// IdleTimeout (1 minute if ReadTimeout is disabled). A negative value disables a timeout,
// which long-lived responses such as server-sent events need for WriteTimeout.
type Config struct {
	// LocalhostDomain has no effect.
	//
	// Deprecated: chissy has never used this field. It is kept for compatibility only.
	LocalhostDomain   string        `env:"LOCALHOST_DOMAIN"`
	SSL               SSL           `validate:"required_if=ProductionMode true"`
	ReadTimeout       time.Duration `env:"READ_TIMEOUT" default:"1m"`
	ReadHeaderTimeout time.Duration `env:"READ_HEADER_TIMEOUT" default:"15s"`
	WriteTimeout      time.Duration `env:"WRITE_TIMEOUT" default:"1m"`
	Port              uint16        `env:"PORT" validate:"min=80,max=65535"`
	ProductionMode    bool          `env:"PROD"`
	IdleTimeout       time.Duration `env:"IDLE_TIMEOUT"`
}

// SSL contains the configuration for SSL/TLS certificates.
// It supports automatic certificate management through Let's Encrypt.
type SSL struct {
	Email string `env:"EMAIL" validate:"email"`
	// DomainList holds the domains to serve, without the www subdomains: chissy adds
	// "www." + domain for every entry.
	DomainList []string
}

// ServerOption defines a function that configures a server instance.
// It follows the functional options pattern for flexible server configuration.
type ServerOption func(*Server)

// WithMetricsServer enables Prometheus metrics server on the specified port of all interfaces,
// in both production and development modes.
// This allows monitoring of server metrics through the /metrics endpoint.
// Use WithMetricsServerAddr to keep the metrics off public interfaces.
func WithMetricsServer(port uint16) ServerOption {
	return WithMetricsServerAddr(net.JoinHostPort("", faststrconv.Uint162String(port)))
}

// WithMetricsServerAddr is WithMetricsServer with a "host:port" address to listen on,
// for example "127.0.0.1:9090".
func WithMetricsServerAddr(addr string) ServerOption {
	return func(s *Server) {
		s.metricsEnabled = true
		s.metricsAddr = addr
	}
}

// WithHSTS sets the value of the Strict-Transport-Security header sent in production mode,
// for example "max-age=86400". The default is "max-age=31536000; includeSubDomains; preload",
// which forces HTTPS on every subdomain for a year.
// An empty value disables the header. Browsers that have already received the header keep the
// policy until it expires; send "max-age=0" to make them drop it.
func WithHSTS(value string) ServerOption {
	return func(s *Server) {
		s.hstsHeader = value
	}
}

// WithHTTP3 enables HTTP/3 support for the server on the UDP port with the number of Config.Port.
// HTTP/3 provides improved performance and reliability over HTTP/2.
func WithHTTP3() ServerOption {
	return func(s *Server) {
		s.http3Enabled = true
	}
}

// WithTLS12 lowers the minimum TLS version of the HTTP/1.1 and HTTP/2 server from 1.3 to 1.2,
// for clients that do not support TLS 1.3. HTTP/3 always uses TLS 1.3.
func WithTLS12() ServerOption {
	return func(s *Server) {
		s.minTLSVersion = tls.VersionTLS12
	}
}

// NewServer creates a new HTTP server instance with the given configuration and options.
// It initializes the server with default settings and applies any provided options.
func NewServer(ctx context.Context, config Config, opts ...ServerOption) *Server {
	s := &Server{
		ctx:           ctx,
		config:        config.withDefaultTimeouts(),
		minTLSVersion: tls.VersionTLS13,
		hstsHeader:    defaultHSTSHeader,
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

func (c Config) withDefaultTimeouts() Config {
	if c.ReadTimeout == 0 {
		c.ReadTimeout = defaultReadTimeout
	}
	if c.ReadHeaderTimeout == 0 {
		c.ReadHeaderTimeout = defaultReadHeaderTimeout
		if c.ReadTimeout > 0 {
			c.ReadHeaderTimeout = min(c.ReadHeaderTimeout, c.ReadTimeout)
		}
	}
	if c.WriteTimeout == 0 {
		c.WriteTimeout = defaultWriteTimeout
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = defaultIdleTimeout
		if c.ReadTimeout > 0 {
			c.IdleTimeout = c.ReadTimeout
		}
	}

	return c
}

type Server struct {
	ctx                context.Context
	http1And2Server    *http.Server
	http3Server        *http3.Server
	httpRedirectServer *http.Server
	metricsServer      *http.Server
	config             Config
	metricsAddr        string
	hstsHeader         string
	metricsEnabled     bool
	http3Enabled       bool
	minTLSVersion      uint16 // minTLSVersion specifies the minimum supported TLS version for secure connections in the http/1.1 and http2 server.
}

// Launch starts the HTTP server with the provided route handlers.
// It supports both HTTP/1.1, HTTP/2, and optionally HTTP/3 protocols.
// In production mode, it also sets up SSL/TLS with automatic certificate management.
// Returns an error if the server fails to start or encounters a fatal error.
func (s *Server) Launch(setupHandlers SetUpHandlers) error {
	domainsPlusWWWDomains := s.getDomainsPlusWWWDomains()

	router := s.newRouter(setupHandlers)
	s.newHTTP1And2Server(router)

	// Create a channel for server errors
	serverErrors := make(chan error, 4) // Buffer size 4 for HTTP1/2, HTTP3, redirect, and metrics servers

	if s.metricsEnabled {
		s.newMetricsServer()

		go func() {
			if err := s.metricsServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serverErrors <- fmt.Errorf("metrics server failed: %w", err)
			}
		}()
	}

	// Start the servers based on the mode
	if s.config.ProductionMode {
		certManager := autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(domainsPlusWWWDomains...),
			Cache:      autocert.DirCache("certs"),
			Email:      s.config.SSL.Email,
		}

		tlsConfig1and2 := s.newHTTP1And2TLSConfig(&certManager)

		s.httpRedirectServer = &http.Server{
			Addr:              ":http",
			Handler:           certManager.HTTPHandler(s.redirectToHTTPS()),
			ReadTimeout:       s.config.ReadTimeout,
			ReadHeaderTimeout: s.config.ReadHeaderTimeout,
			WriteTimeout:      s.config.WriteTimeout,
			IdleTimeout:       s.config.IdleTimeout,
		}
		go func() {
			if err := s.httpRedirectServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				serverErrors <- fmt.Errorf("HTTP redirect server failed: %w", err)
			}
		}()

		// HTTP 1.1 and HTTP/2 server
		go func() {
			s.http1And2Server.TLSConfig = tlsConfig1and2
			err := s.http1And2Server.ListenAndServeTLS("", "")
			serverErrors <- fmt.Errorf("HTTP1/2 server failed: %w", err)
		}()

		// HTTP/3 server if enabled
		if s.http3Enabled {
			s.newHTTP3Server(router)

			tlsConfig3 := certManager.TLSConfig()
			tlsConfig3.MinVersion = tls.VersionTLS13
			tlsConfig3.GetCertificate = certManager.GetCertificate
			tlsConfig3.NextProtos = []string{nextProtoH3, nextProtoH3_29}

			go func() {
				s.http3Server.TLSConfig = tlsConfig3
				err := s.http3Server.ListenAndServe()
				serverErrors <- fmt.Errorf("HTTP3 server failed: %w", err)
			}()
		}
	} else {
		go func() {
			err := s.http1And2Server.ListenAndServe()
			serverErrors <- fmt.Errorf("HTTP server failed: %w", err)
		}()
	}

	// Wait for shutdown signal or server errors
	var shutdownErr error
	select {
	case err := <-serverErrors:
		shutdownErr = err
	case <-s.ctx.Done():
		shutdownErr = s.ctx.Err()
	}

	// Create a timeout context for shutdown
	shutdownCtx, cancel := context.WithTimeout(context.Background(), timeOutDuration)
	defer cancel()

	// Wait for all shutdowns to complete
	if err := s.shutdown(shutdownCtx); err != nil {
		// If there was an error during shutdown, combine it with the original error
		shutdownErr = fmt.Errorf("%v; additionally, shutdown error: %w", shutdownErr, err)
	}

	return shutdownErr
}

func (s *Server) newRouter(setupHandlers SetUpHandlers) *chi.Mux {
	router := chi.NewRouter()
	if s.config.ProductionMode {
		if s.hstsHeader != "" {
			router.Use(advertiseHSTS(s.hstsHeader))
		}
		if s.http3Enabled {
			router.Use(advertiseHTTP3(s.config.Port))
		}
	}
	setupHandlers(router)

	return router
}

func (s *Server) newHTTP1And2TLSConfig(certManager *autocert.Manager) *tls.Config {
	tlsConfig := certManager.TLSConfig()
	tlsConfig.MinVersion = s.minTLSVersion

	return tlsConfig
}

func (s *Server) shutdown(ctx context.Context) error {
	g, gCtx := errgroup.WithContext(ctx)

	if s.http1And2Server != nil {
		g.Go(func() error {
			return shutdownHTTPServer(gCtx, "HTTP1/2", s.http1And2Server)
		})
	}

	if s.httpRedirectServer != nil {
		g.Go(func() error {
			return shutdownHTTPServer(gCtx, "HTTP redirect", s.httpRedirectServer)
		})
	}

	if s.http3Server != nil {
		g.Go(func() error {
			err := s.http3Server.Shutdown(gCtx)
			if err == nil {
				return nil
			}

			closeErr := s.http3Server.Close()
			if closeErr != nil {
				return fmt.Errorf("failed graceful shutdown (%w) and force close (%v) of HTTP3 server",
					err, closeErr)
			}
			return fmt.Errorf("failed graceful shutdown of HTTP3 server: %w", err)
		})
	}

	if s.metricsServer != nil {
		g.Go(func() error {
			return shutdownHTTPServer(gCtx, "metrics", s.metricsServer)
		})
	}

	return g.Wait()
}

func shutdownHTTPServer(ctx context.Context, name string, server *http.Server) error {
	err := server.Shutdown(ctx)
	if err == nil {
		return nil
	}

	closeErr := server.Close()
	if closeErr != nil {
		return fmt.Errorf("failed graceful shutdown (%w) and force close (%v) of %s server",
			err, closeErr, name)
	}
	return fmt.Errorf("failed graceful shutdown of %s server: %w", name, err)
}

// getDomainsPlusWWWDomains generates a list of domains including their www subdomains
// for SSL certificate management. This ensures both apex and www domains are covered.
func (s *Server) getDomainsPlusWWWDomains() (domainsWithWWW []string) {
	domainsWithWWW = make([]string, len(s.config.SSL.DomainList)*2)
	for i := range s.config.SSL.DomainList {
		s.config.SSL.DomainList[i] = strings.TrimSpace(s.config.SSL.DomainList[i])
		domainsWithWWW[i*2] = s.config.SSL.DomainList[i]
		domainsWithWWW[i*2+1] = "www." + s.config.SSL.DomainList[i]
	}

	return domainsWithWWW
}

// redirectToHTTPS creates an HTTP handler that redirects all HTTP traffic to HTTPS.
// It preserves the original request path and query parameters during redirection.
func (s *Server) redirectToHTTPS() http.Handler {
	fn := func(w http.ResponseWriter, r *http.Request) {
		requestHost, ok := normalizeRequestHost(r.Host)
		if !ok {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
			return
		}

		domainToRedirect, ok := s.redirectDomain(requestHost)
		if !ok {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
			return
		}

		// Unlike r.RequestURI, this has no scheme and host when the request target is in absolute form.
		// A target without a leading slash ("*" or an opaque URL) would run into the domain name.
		requestURI := r.URL.RequestURI()
		if !strings.HasPrefix(requestURI, "/") {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		http.Redirect(w, r, "https://"+domainToRedirect+requestURI, http.StatusPermanentRedirect)
	}

	return http.HandlerFunc(fn)
}

func normalizeRequestHost(hostPort string) (string, bool) {
	if hostPort == "" || hostPort != strings.TrimSpace(hostPort) {
		return "", false
	}

	host := hostPort
	if strings.Contains(hostPort, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(hostPort)
		if err != nil || port == "" {
			return "", false
		}
		if _, err = strconv.ParseUint(port, 10, 16); err != nil {
			return "", false
		}
	}

	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, `/\`) {
		return "", false
	}

	return host, true
}

func (s *Server) redirectDomain(requestHost string) (string, bool) {
	domains := make([]string, 0, len(s.config.SSL.DomainList))
	for _, configuredDomain := range s.config.SSL.DomainList {
		domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(configuredDomain), "."))
		if domain == "" || strings.ContainsAny(domain, `:/\`) {
			continue
		}
		domains = append(domains, domain)
	}

	if strings.HasPrefix(requestHost, "www.") {
		apexDomain := strings.TrimPrefix(requestHost, "www.")
		for _, domain := range domains {
			if domain == apexDomain {
				return domain, true
			}
		}
	}

	for _, domain := range domains {
		if requestHost == domain || requestHost == "www."+domain {
			return domain, true
		}
	}

	return "", false
}

// newHTTP1And2Server initializes an HTTP server for HTTP/1.1 and HTTP/2 protocols.
// It configures the server with the provided router and timeout settings.
func (s *Server) newHTTP1And2Server(router *chi.Mux) {
	s.http1And2Server = &http.Server{
		Addr:              net.JoinHostPort("", faststrconv.Uint162String(s.config.Port)),
		Handler:           router,
		ReadTimeout:       s.config.ReadTimeout,
		ReadHeaderTimeout: s.config.ReadHeaderTimeout,
		WriteTimeout:      s.config.WriteTimeout,
		IdleTimeout:       s.config.IdleTimeout,
		ErrorLog:          log.New(newFilteringWriter(), "", 0),
	}
}

// newMetricsServer initializes an HTTP server that exposes Prometheus metrics at /metrics.
func (s *Server) newMetricsServer() {
	metricsMux := http.NewServeMux()
	metricsMux.Handle("/metrics", promhttp.Handler())

	s.metricsServer = &http.Server{
		Addr:              s.metricsAddr,
		Handler:           metricsMux,
		ReadTimeout:       s.config.ReadTimeout,
		ReadHeaderTimeout: s.config.ReadHeaderTimeout,
		WriteTimeout:      s.config.WriteTimeout,
		IdleTimeout:       s.config.IdleTimeout,
	}
}

// newHTTP3Server initializes an HTTP/3 server with optimized QUIC configuration.
// It sets up connection limits, performance parameters, and security settings
// for optimal HTTP/3 operation.
func (s *Server) newHTTP3Server(router *chi.Mux) {
	s.http3Server = &http3.Server{
		Addr:    net.JoinHostPort("", faststrconv.Uint162String(s.config.Port)),
		Handler: router,
		QUICConfig: &quic.Config{
			// Connection limits
			MaxIncomingStreams:    1000,
			MaxIncomingUniStreams: 1000,

			// Performance & resource management
			MaxConnectionReceiveWindow: 15 * 1024 * 1024, // 15MB per connection
			MaxStreamReceiveWindow:     6 * 1024 * 1024,  // 6MB per stream
			InitialStreamReceiveWindow: 512 * 1024,       // 512KB initial window
			MaxIdleTimeout:             30 * time.Second,
			HandshakeIdleTimeout:       10 * time.Second,

			// Security & stability
			DisablePathMTUDiscovery: false,
		},
	}
}
