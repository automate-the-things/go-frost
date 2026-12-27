package storage_test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-frost/pkg/storage"
)

// The function between the two markers is a copy of the example in doc.go.
// TestDocExampleMatches fails when the two differ.

// begin doc example

// putInMemory stores data in a backend from storage.NewMemoryBackend. The
// caller owns the backend: Close erases every entry, so call it only when the
// data is no longer needed.
func putInMemory(backend storage.Backend, data []byte) error {
	opts := storage.DefaultOptions()
	opts.TTL = 3600 // 1 hour expiration
	return backend.Put("frost/keypackages/key1.json", data, opts)
}

// end doc example

func TestDocExample_PutInMemory(t *testing.T) {
	backend := storage.NewMemoryBackend()
	defer func() {
		if err := backend.Close(); err != nil {
			t.Error(err)
		}
	}()

	want := []byte("key package")
	if err := putInMemory(backend, want); err != nil {
		t.Fatal(err)
	}
	got, err := backend.Get("frost/keypackages/key1.json")
	if err != nil {
		t.Fatalf("stored value is not readable: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestDocExampleMatches(t *testing.T) {
	src, err := os.ReadFile("doc_test.go")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile("doc.go")
	if err != nil {
		t.Fatal(err)
	}

	_, example, _ := strings.Cut(string(src), "\n// begin doc example\n")
	example, _, found := strings.Cut(example, "\n// end doc example\n")
	if !found {
		t.Fatal("markers not found in doc_test.go")
	}

	var docLines, lines []string
	for _, line := range strings.Split(string(doc), "\n") {
		docLines = append(docLines, strings.TrimSpace(strings.TrimPrefix(line, "//")))
	}
	for _, line := range strings.Split(strings.TrimSpace(example), "\n") {
		lines = append(lines, strings.TrimSpace(line))
	}
	if !strings.Contains(strings.Join(docLines, "\n"), strings.Join(lines, "\n")) {
		t.Errorf("doc.go does not contain this example:\n%s", example)
	}
}
