package tpmcheck

import (
	"strings"
	"testing"

	"davidanastasov.com/signet/dbusapi"
)

// hardened is a TPM set up as Signet recommends.
var hardened = dbusapi.TPMConfig{
	Manufacturer:    "INTC",
	FirmwareVersion: 0x0258000200000001,
	SpecRevision:    159,
	LockoutAuthSet:  true,
	PlatformEnabled: true,
	LockoutCounter:  2,
	MaxAuthFail:     32,
	LockoutInterval: 7200,
	LockoutRecovery: 86400,
}

func TestReport(t *testing.T) {
	var b strings.Builder
	if Print(&b, Check(hardened)) {
		t.Error("hardened TPM failed")
	}
	want := `info  TPM 2.0 by INTC, firmware 600.2.0.1, spec 1.59
ok    lockout password set: without it nobody can reset the lockout or clear the TPM from the OS
ok    owner password empty, as Signet needs
ok    32 wrong PINs, then one more every 2h
info  after a wrong lockout password, the next try waits 1d
info  2 of 32 wrong tries counted now
info  the lockout password can clear the TPM from the OS (disableClear is off)
info  platform hierarchy enabled: normal, the firmware holds its password
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestResults(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*dbusapi.TPMConfig)
		want   Result
		text   string
	}{
		{"no lockout password", func(f *dbusapi.TPMConfig) { f.LockoutAuthSet = false }, Fail, "no lockout password"},
		{"owner password", func(f *dbusapi.TPMConfig) { f.OwnerAuthSet = true }, Fail, "owner password set"},
		{"protection off", func(f *dbusapi.TPMConfig) { f.LockoutInterval = 0 }, Fail, "protection is off"},
		{"no tries", func(f *dbusapi.TPMConfig) { f.MaxAuthFail = 0 }, Fail, "always in lockout"},
		{"missing command", func(f *dbusapi.TPMConfig) { f.MissingCommands = []string{"PolicyNV"} }, Fail, "PolicyNV"},
		{"many tries", func(f *dbusapi.TPMConfig) { f.MaxAuthFail = 33 }, Warn, "33 wrong PINs"},
		{"short interval", func(f *dbusapi.TPMConfig) { f.LockoutInterval = 600 }, Warn, "every 10m"},
		{"in lockout", func(f *dbusapi.TPMConfig) { f.InLockout = true }, Warn, "is in lockout"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := hardened
			c.change(&f)
			var found bool
			for _, got := range Check(f) {
				if strings.Contains(got.Text, c.text) {
					found = true
					if got.Result != c.want {
						t.Errorf("%q: %s, want %s", got.Text, got.Result, c.want)
					}
					if c.want != OK && c.want != Info && got.Fix == "" {
						t.Errorf("%q: no fix", got.Text)
					}
				}
			}
			if !found {
				t.Errorf("no finding contains %q", c.text)
			}
		})
	}
}
