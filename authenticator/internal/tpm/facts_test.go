package tpm

import (
	"testing"

	"github.com/google/go-tpm/tpm2"

	"davidanastasov.com/signet/authenticator/internal/tpmtest"
)

func TestFacts(t *testing.T) {
	sw := tpmtest.Start(t)
	dev, err := New(sw.Path)
	if err != nil {
		t.Fatal(err)
	}
	f, err := dev.Facts()
	if err != nil {
		t.Fatal(err)
	}
	if f.OwnerAuthSet || f.LockoutAuthSet || f.DisableClear || f.InLockout {
		t.Errorf("fresh TPM: %+v", f)
	}
	if f.Manufacturer == "" || f.SpecRevision < 100 || !f.PlatformEnabled {
		t.Errorf("fresh TPM: %+v", f)
	}
	if len(f.Missing) != 0 {
		t.Errorf("swtpm lacks %v", f.Missing)
	}

	sw.SetLockout(t, 32, 3600, 86400)
	sw.SetAuth(t, tpm2.TPMRHOwner, []byte("owner"))
	sw.SetAuth(t, tpm2.TPMRHLockout, []byte("lockout"))
	if f, err = dev.Facts(); err != nil {
		t.Fatal(err)
	}
	want := Lockout{Failed: 0, Max: 32}
	if !f.OwnerAuthSet || !f.LockoutAuthSet || f.Lockout != want || f.LockoutInterval != 3600 || f.LockoutRecovery != 86400 {
		t.Errorf("after setup: %+v", f)
	}
}
