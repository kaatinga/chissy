package chissy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

// newStaticRoot creates a file tree to serve and a secret file next to it, outside the root.
func newStaticRoot(t *testing.T) http.Dir {
	t.Helper()

	parent := t.TempDir()
	for name, content := range map[string]string{
		"secret.txt":                     "outside",
		"root/app.js":                    "script",
		"root/.env":                      "TOKEN=1",
		"root/.git/config":               "git",
		"root/.well-known/security.txt":  "contact",
		"root/.well-known/.hidden":       "hidden",
		"root/docs/index.html":           "docs index",
		"root/docs/.htpasswd":            "password",
		"root/plain/file.txt":            "file",
		"root/plain/.well-known/a.txt":   "nested",
		"root/weird/index.html/file.txt": "index.html is a directory",
	} {
		file := filepath.Join(parent, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return http.Dir(filepath.Join(parent, "root"))
}

func serve(handler http.Handler, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(method, target, nil))

	return rec
}

func TestStatic(t *testing.T) {
	root := newStaticRoot(t)
	router := chi.NewRouter()
	Static(router, "/assets", root)
	router.Route("/sub", func(r chi.Router) {
		Static(r, "/assets", root)
	})

	tests := []struct {
		path       string
		wantStatus int
		wantBody   string
	}{
		{path: "/app.js", wantStatus: http.StatusOK, wantBody: "script"},
		{path: "/plain/file.txt", wantStatus: http.StatusOK, wantBody: "file"},
		{path: "/docs/", wantStatus: http.StatusOK, wantBody: "docs index"},
		{path: "/.well-known/security.txt", wantStatus: http.StatusOK, wantBody: "contact"},
		{path: "/missing.txt", wantStatus: http.StatusNotFound},
		// Dotfiles.
		{path: "/.env", wantStatus: http.StatusNotFound},
		{path: "/%2eenv", wantStatus: http.StatusNotFound},
		{path: "/.git/config", wantStatus: http.StatusNotFound},
		{path: "/docs/.htpasswd", wantStatus: http.StatusNotFound},
		{path: "/.well-known/.hidden", wantStatus: http.StatusNotFound},
		{path: "/plain/.well-known/a.txt", wantStatus: http.StatusNotFound},
		// Directory listings.
		{path: "/", wantStatus: http.StatusNotFound},
		{path: "/plain/", wantStatus: http.StatusNotFound},
		{path: "/plain", wantStatus: http.StatusNotFound},
		{path: "/.well-known/", wantStatus: http.StatusNotFound},
		{path: "/weird/", wantStatus: http.StatusNotFound},
		// Path traversal.
		{path: "/../secret.txt", wantStatus: http.StatusNotFound},
		{path: "/docs/../../secret.txt", wantStatus: http.StatusNotFound},
		{path: "/%2e%2e/secret.txt", wantStatus: http.StatusNotFound},
		{path: "/..%2fsecret.txt", wantStatus: http.StatusNotFound},
		{path: "/..%5csecret.txt", wantStatus: http.StatusNotFound},
	}

	for _, prefix := range []string{"/assets", "/sub/assets"} {
		for _, tt := range tests {
			t.Run(prefix+tt.path, func(t *testing.T) {
				rec := serve(router, http.MethodGet, prefix+tt.path)
				if rec.Code != tt.wantStatus {
					t.Errorf("GET status = %d, want %d", rec.Code, tt.wantStatus)
				}
				if tt.wantStatus == http.StatusOK && rec.Body.String() != tt.wantBody {
					t.Errorf("GET body = %q, want %q", rec.Body.String(), tt.wantBody)
				}

				if rec = serve(router, http.MethodHead, prefix+tt.path); rec.Code != tt.wantStatus {
					t.Errorf("HEAD status = %d, want %d", rec.Code, tt.wantStatus)
				}
			})
		}
	}
}

func TestStatic_rootPath(t *testing.T) {
	router := chi.NewRouter()
	Static(router, "/", newStaticRoot(t))

	if rec := serve(router, http.MethodGet, "/app.js"); rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if rec := serve(router, http.MethodGet, "/.env"); rec.Code != http.StatusNotFound {
		t.Errorf("dotfile status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestStatic_redirect(t *testing.T) {
	root := newStaticRoot(t)
	router := chi.NewRouter()
	Static(router, "/assets", root)
	router.Route("/sub", func(r chi.Router) {
		Static(r, "/assets", root)
		r.Route("/{tenant}", func(r chi.Router) {
			Static(r, "/files", root)
		})
	})

	tests := []struct {
		target       string
		wantLocation string
	}{
		{target: "/assets", wantLocation: "/assets/"},
		{target: "/sub/assets", wantLocation: "/sub/assets/"},
		{target: "/sub/assets?v=1", wantLocation: "/sub/assets/?v=1"},
		{target: "/sub/acme/files", wantLocation: "/sub/acme/files/"},
	}

	for _, tt := range tests {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(method+" "+tt.target, func(t *testing.T) {
				rec := serve(router, method, tt.target)
				if rec.Code != http.StatusMovedPermanently {
					t.Errorf("status = %d, want %d", rec.Code, http.StatusMovedPermanently)
				}
				if got := rec.Header().Get("Location"); got != tt.wantLocation {
					t.Errorf("Location = %q, want %q", got, tt.wantLocation)
				}
			})
		}
	}

	t.Run("never leaves the host", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.URL.Path = "//evil.example/open"
		rec := httptest.NewRecorder()
		redirectToTrailingSlash(rec, req)
		if got, want := rec.Header().Get("Location"), "/evil.example/open/"; got != want {
			t.Errorf("Location = %q, want %q", got, want)
		}
	})
}

func TestStaticWithOptions(t *testing.T) {
	root := newStaticRoot(t)

	t.Run("dotfiles", func(t *testing.T) {
		router := chi.NewRouter()
		StaticWithOptions(router, "/assets", root, WithDotfiles())

		if rec := serve(router, http.MethodGet, "/assets/.env"); rec.Code != http.StatusOK {
			t.Errorf("dotfile status = %d, want %d", rec.Code, http.StatusOK)
		}
		if rec := serve(router, http.MethodGet, "/assets/"); rec.Code != http.StatusNotFound {
			t.Errorf("listing status = %d, want %d", rec.Code, http.StatusNotFound)
		}
	})

	t.Run("listing hides dotfiles", func(t *testing.T) {
		router := chi.NewRouter()
		StaticWithOptions(router, "/assets", root, WithDirectoryListing())

		rec := serve(router, http.MethodGet, "/assets/")
		if rec.Code != http.StatusOK {
			t.Fatalf("listing status = %d, want %d", rec.Code, http.StatusOK)
		}
		body := rec.Body.String()
		if !strings.Contains(body, "app.js") || !strings.Contains(body, wellKnownDir) {
			t.Errorf("listing lacks public entries: %s", body)
		}
		if strings.Contains(body, ".env") || strings.Contains(body, ".git") {
			t.Errorf("listing exposes dotfiles: %s", body)
		}
	})

	t.Run("listing with dotfiles", func(t *testing.T) {
		router := chi.NewRouter()
		StaticWithOptions(router, "/assets", root, WithDirectoryListing(), WithDotfiles())

		if body := serve(router, http.MethodGet, "/assets/").Body.String(); !strings.Contains(body, ".env") {
			t.Errorf("listing lacks dotfiles: %s", body)
		}
	})
}

func TestStatic_invalidPath(t *testing.T) {
	for _, path := range []string{"", "assets", "/{id}", "/assets/*"} {
		t.Run(path, func(t *testing.T) {
			defer func() {
				message, ok := recover().(string)
				if !ok || !strings.HasPrefix(message, "Static ") {
					t.Errorf("panic = %q, want a message from Static", message)
				}
			}()
			Static(chi.NewRouter(), path, http.Dir("."))
		})
	}
}
