//go:build !unix

package shadesmar_test

import "testing"

func mkfifoTest(t *testing.T, _ string) {
	t.Helper()
	t.Skip("mkfifo unsupported on this platform")
}
