//go:build !signettest

package prompt_test

import (
	"testing"

	"davidanastasov.com/signet/client/internal/fakes"
	"davidanastasov.com/signet/client/internal/prompt"
)

// A release build must not let another program of the user pick the dialog.
func TestReleaseIgnoresSignetPinentry(t *testing.T) {
	dir := t.TempDir()
	program, _ := fakes.Pinentry(t, dir)
	t.Setenv("SIGNET_PINENTRY", program)
	t.Setenv("PATH", t.TempDir())
	if p, err := prompt.FindPinentry(); err == nil {
		t.Fatalf("used %s from SIGNET_PINENTRY", p.Program)
	}
}
