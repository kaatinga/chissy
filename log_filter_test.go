package chissy

import (
	"log"
	"os"
	"path/filepath"
	"testing"
)

func TestFilteringWriter(t *testing.T) {
	stderr, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stderr.Close() }()

	original := os.Stderr
	os.Stderr = stderr
	defer func() { os.Stderr = original }()

	writer := newFilteringWriter()
	for _, message := range []string{
		"http: TLS handshake error from 192.0.2.1:1234: EOF\n",
		"http: panic serving 192.0.2.1:1234\n",
	} {
		// A short count would make the caller report io.ErrShortWrite, even for dropped messages.
		if n, err := writer.Write([]byte(message)); n != len(message) || err != nil {
			t.Errorf("Write(%q) = %d, %v, want %d, nil", message, n, err, len(message))
		}
	}
	log.New(writer, "", 0).Print("via logger")

	got, err := os.ReadFile(stderr.Name())
	if err != nil {
		t.Fatal(err)
	}
	if want := "http: panic serving 192.0.2.1:1234\nvia logger\n"; string(got) != want {
		t.Errorf("stderr = %q, want %q", got, want)
	}
}
