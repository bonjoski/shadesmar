//go:build unix

package shadesmar_test

import (
	"syscall"
	"testing"
)

func mkfifoTest(t *testing.T, path string) {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
}
