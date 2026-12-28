package main

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
)

func TestServiceKeyLifecycle(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("service fixture runs as an unprivileged user")
	}
	root := filepath.Join(t.TempDir(), "service")
	a, changed, err := serviceKey(root)
	if err != nil || changed {
		t.Fatal(err)
	}
	b, _, err := serviceKey(root)
	if err != nil || !bytes.Equal(a, b) {
		t.Fatal("identity did not persist")
	}
	other := filepath.Join(t.TempDir(), "other")
	c, _, err := serviceKey(other)
	if err != nil || bytes.Equal(a, c) {
		t.Fatal("services share identity")
	}
	text := publicText(a.Public().(ed25519.PublicKey))
	decoded, err := publicBytes(text)
	if err != nil || len(text) != 45 || !bytes.Equal(decoded, a[32:]) {
		t.Fatal("public encoding")
	}
	copyRoot := filepath.Join(t.TempDir(), "copy")
	os.Mkdir(copyRoot, 0700)
	raw, _ := os.ReadFile(filepath.Join(root, "key"))
	os.WriteFile(filepath.Join(copyRoot, "key"), raw, 0600)
	d, changed, err := serviceKey(copyRoot)
	if err != nil || !changed || bytes.Equal(a, d) {
		t.Fatal("copied identity was not replaced")
	}
}
