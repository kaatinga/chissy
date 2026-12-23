# Chissy

A modern, production-ready HTTP server implementation in Go that supports HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) protocols with automatic SSL/TLS certificate management.

## Features

- **Multi-Protocol Support**
  - HTTP/1.1 and HTTP/2 support
  - Optional HTTP/3 (QUIC) support with optimized configuration
  - Automatic protocol negotiation

- **Security**
  - Automatic SSL/TLS certificate management using Let's Encrypt
  - Automatic HTTP to HTTPS redirection
  - TLS 1.3 by default, TLS 1.2 on request
  - Configurable HSTS header in production mode

- **Performance & Reliability**
  - Configurable timeouts and server settings
  - Optimized QUIC configuration for HTTP/3
  - Graceful shutdown support
  - Connection and stream limits management

- **Monitoring**
  - Optional Prometheus metrics integration
  - Built-in metrics endpoint

- **Development**
  - Production and development modes
  - Built with [Chi](https://github.com/go-chi/chi) router
  - Static file handler that hides dotfiles and directory listings

## Installation

```bash
go get github.com/kaatinga/chissy/v2
```

## Quick Start

### Basic Example

```go
package main

import (
    "context"
    "log"
    "net/http"
    "time"

    "github.com/kaatinga/chissy/v2"
    "github.com/go-chi/chi/v5"
)

func main() {
    config := chissy.Config{
        Port:              8080,
        ReadTimeout:       1 * time.Minute,
        ReadHeaderTimeout: 15 * time.Second,
        WriteTimeout:      1 * time.Minute,
    }

    server := chissy.NewServer(context.Background(), config)
    
    setupHandlers := func(r *chi.Mux) {
        r.Get("/", func(w http.ResponseWriter, r *http.Request) {
            w.Write([]byte("Hello, World!"))
        })
    }

    if err := server.Launch(setupHandlers); err != nil {
        log.Fatal(err)
    }
}
```

### Production Mode with SSL and HTTP/3

```go
config := chissy.Config{
    ProductionMode: true,
    Port:          443,
    SSL: chissy.SSL{
        Email:      "your-email@example.com",
        DomainList: []string{"example.com"}, // www.example.com is added automatically
    },
    ReadTimeout:       1 * time.Minute,
    ReadHeaderTimeout: 15 * time.Second,
    WriteTimeout:      1 * time.Minute,
}

// Create server with HTTP/3 and metrics enabled
server := chissy.NewServer(
    context.Background(), 
    config,
    chissy.WithHTTP3(),
    chissy.WithMetricsServerAddr("127.0.0.1:9090"),
)
```

In production mode chissy also listens on port 80 to answer Let's Encrypt challenges and redirect
HTTP requests to HTTPS. Certificates are cached in the `certs` directory under the working directory.

## Configuration

### Config Fields

Chissy does not read environment variables: fill in `chissy.Config` yourself. The struct has `env`,
`default` and `validate` tags, so you can pass it to a configuration loader that understands them;
the variable names below are the ones in the `env` tags.

| Field | `env` tag | Description | Default |
|-------|-----------|-------------|---------|
| `Port` | `PORT` | Server port, TCP and (with HTTP/3) UDP | none, set it explicitly |
| `ProductionMode` | `PROD` | Serve HTTPS with Let's Encrypt certificates | `false` |
| `SSL.Email` | `EMAIL` | Contact email for Let's Encrypt | - |
| `SSL.DomainList` | - | Domains to serve in production mode, without `www.` | - |
| `ReadTimeout` | `READ_TIMEOUT` | Time to read a whole request | 1m |
| `ReadHeaderTimeout` | `READ_HEADER_TIMEOUT` | Time to read request headers | 15s, or `ReadTimeout` if shorter |
| `WriteTimeout` | `WRITE_TIMEOUT` | Time to write a response | 1m |
| `IdleTimeout` | `IDLE_TIMEOUT` | Time to keep an idle connection open | `ReadTimeout`, or 1m if that is disabled |
| `LocalhostDomain` | `LOCALHOST_DOMAIN` | Deprecated, has no effect | - |

`NewServer` applies the timeout defaults to fields left at zero. A negative value disables a timeout;
set `WriteTimeout: -1` if you serve long downloads, server-sent events or other streams.
The timeouts apply to HTTP/1.1 and HTTP/2; HTTP/3 uses the QUIC settings below.

### Server Options

- `WithHTTP3()`: enables HTTP/3 on the UDP port with the same number as `Port`
- `WithTLS12()`: accepts TLS 1.2 clients over HTTP/1.1 and HTTP/2; the default minimum is TLS 1.3
- `WithHSTS(value string)`: sets the `Strict-Transport-Security` header sent in production mode. The
  default is `max-age=31536000; includeSubDomains; preload`, which forces HTTPS on all subdomains for a
  year; an empty value disables the header
- `WithMetricsServer(port uint16)`: serves Prometheus metrics at `/metrics` on all interfaces, in both
  production and development modes
- `WithMetricsServerAddr(addr string)`: the same, on an address such as `127.0.0.1:9090`

## Static Files

`Static` serves files from an `http.FileSystem` on GET and HEAD requests, also inside nested routers:

```go
setupHandlers := func(r *chi.Mux) {
    chissy.Static(r, "/assets", http.Dir("public"))
}
```

Dotfiles (except a top-level `.well-known`) and directories without an `index.html` respond with 404.
To serve them, use `StaticWithOptions` with `WithDotfiles()` or `WithDirectoryListing()`.

## HTTP/3 Configuration

When HTTP/3 is enabled, the server uses optimized QUIC settings:

- Max incoming streams: 1000
- Max incoming unidirectional streams: 1000
- Connection receive window: 15MB
- Stream receive window: 6MB
- Initial stream receive window: 512KB
- Max idle timeout: 30 seconds
- Handshake idle timeout: 10 seconds

## Development

### Running Tests

```bash
go test -race ./...
```

### Building

```bash
go build
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Contributing

Please read [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for details on our code of conduct and the process for submitting pull requests.
