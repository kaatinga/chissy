package chissy

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"github.com/go-chi/chi/v5"
)

const (
	indexPage    = "index.html"
	wellKnownDir = ".well-known"
)

// StaticOption configures the file handler registered by StaticWithOptions.
type StaticOption func(*staticFileSystem)

// WithDotfiles allows serving files and directories whose names start with a dot.
// They are hidden by default because they often hold secrets (.env, .git).
func WithDotfiles() StaticOption {
	return func(s *staticFileSystem) {
		s.allowDotfiles = true
	}
}

// WithDirectoryListing enables generated HTML listings for directories without an index.html.
// Such directories respond with 404 by default.
func WithDirectoryListing() StaticOption {
	return func(s *staticFileSystem) {
		s.allowListing = true
	}
}

// Static conveniently sets up a http.FileServer handler to serve
// static files from a http.FileSystem on GET and HEAD requests.
//
// Dotfiles and directory listings are not served; use StaticWithOptions to allow them.
// The top-level .well-known directory (RFC 8615) is not treated as a dotfile.
//
// Static panics if the path does not begin with '/' or contains URL parameters.
func Static(r chi.Router, path string, root http.FileSystem) {
	StaticWithOptions(r, path, root)
}

// StaticWithOptions is Static with options that relax its defaults.
func StaticWithOptions(r chi.Router, path string, root http.FileSystem, opts ...StaticOption) {
	if !strings.HasPrefix(path, "/") {
		panic("Static requires a path that begins with '/'.")
	}
	if strings.ContainsAny(path, "{}*") {
		panic("Static does not permit any URL parameters.")
	}

	if !strings.HasSuffix(path, "/") {
		r.Get(path, redirectToTrailingSlash)
		r.Head(path, redirectToTrailingSlash)
		path += "/"
	}
	path += "*"

	files := &staticFileSystem{root: root}
	for _, opt := range opts {
		opt(files)
	}
	fileServer := http.FileServer(files)

	handler := func(w http.ResponseWriter, r *http.Request) {
		rctx := chi.RouteContext(r.Context())
		pathPrefix := strings.TrimSuffix(rctx.RoutePattern(), "/*")
		http.StripPrefix(pathPrefix, fileServer).ServeHTTP(w, r)
	}
	r.Get(path, handler)
	r.Head(path, handler)
}

// redirectToTrailingSlash appends a slash to the full request path, so the prefix
// of any enclosing router is kept.
func redirectToTrailingSlash(w http.ResponseWriter, r *http.Request) {
	// A single leading slash keeps the target from being read as a "//host" URL.
	target := "/" + strings.TrimLeft(r.URL.EscapedPath(), "/") + "/"
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, http.StatusMovedPermanently)
}

// staticFileSystem hides dotfiles and directories that have no index page.
type staticFileSystem struct {
	root          http.FileSystem
	allowDotfiles bool
	allowListing  bool
}

func (s *staticFileSystem) Open(name string) (http.File, error) {
	if !s.allowDotfiles && hasDotfile(name) {
		return nil, fs.ErrNotExist
	}

	file, err := s.root.Open(name)
	if err != nil {
		return nil, err
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.IsDir() {
		return file, nil
	}

	if !s.allowListing && !s.hasIndexPage(name) {
		_ = file.Close()
		return nil, fs.ErrNotExist
	}
	if !s.allowDotfiles {
		return dotfileHidingDir{File: file, isRoot: path.Clean("/"+name) == "/"}, nil
	}

	return file, nil
}

func (s *staticFileSystem) hasIndexPage(dir string) bool {
	index, err := s.root.Open(path.Join(dir, indexPage))
	if err != nil {
		return false
	}
	defer func() { _ = index.Close() }()

	info, err := index.Stat()

	return err == nil && !info.IsDir()
}

// hasDotfile reports whether any element of the slash-separated path starts with a dot,
// except for a leading .well-known.
func hasDotfile(name string) bool {
	for i, element := range strings.Split(strings.TrimPrefix(name, "/"), "/") {
		if strings.HasPrefix(element, ".") && (i != 0 || element != wellKnownDir) {
			return true
		}
	}

	return false
}

// dotfileHidingDir is a directory that leaves dotfiles out of its listing.
type dotfileHidingDir struct {
	http.File
	isRoot bool
}

func (d dotfileHidingDir) Readdir(count int) ([]fs.FileInfo, error) {
	entries, err := d.File.Readdir(count)
	visible := make([]fs.FileInfo, 0, len(entries))
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".") || (d.isRoot && entry.Name() == wellKnownDir) {
			visible = append(visible, entry)
		}
	}

	return visible, err
}
