package system

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	if err := os.WriteFile(path+".tmp", []byte("left from before, and longer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("one"), 0o600); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	if st, err := os.Stat(path); err != nil || string(b) != "one" || st.Mode().Perm() != 0o600 {
		t.Errorf("%q, %v, %v", b, st, err)
	}
	// A failure leaves neither a changed file nor a temporary one.
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "d", "x"), nil, 0o600)
	if err := WriteFile(filepath.Join(dir, "d"), []byte("two"), 0o600); err == nil {
		t.Error("a file replaced a directory")
	}
	if _, err := os.Stat(filepath.Join(dir, "d.tmp")); !os.IsNotExist(err) {
		t.Error("the temporary file is left")
	}
}
