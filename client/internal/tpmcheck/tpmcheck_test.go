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
	LockoutCounter:  2,
	MaxAuthFail:     32,
	LockoutInterval: 7200,
	LockoutRecovery: 86400,
}

func TestReport(t *testing.T) {
	var b strings.Builder
	if Print(&b, Check(hardened), false) {
		t.Error("hardened TPM failed")
	}

	want := `TPM               info  INTC, firmware 600.2.0.1, spec 1.59
Commands          ok    all that Signet needs
Owner password    ok    empty, as Signet needs
Lockout password  ok    set; after a wrong one, the next try waits 24h
Lockout limit     ok    32 wrong PINs, then 1 more every 2h
Wrong PINs        info  2 of 32 counted

all checks passed
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

func TestReportProblem(t *testing.T) {
	f := hardened
	f.LockoutAuthSet = false
	var b strings.Builder
	if !Print(&b, Check(f)[3:4], true) {
		t.Error("no failure reported")
	}

	want := "Lockout password  \x1b[1;31mFAIL\x1b[0m  not set\n" +
		"                        Anyone with TPM access (root, or malware that became root) can reset the\n" +
		"                        lockout and guess PINs without limit, and clear the TPM.\n" +
		"                        \x1b[36mfix:\x1b[0m sudo tpm2_changeauth -c lockout file:-\n"
	if !strings.HasPrefix(b.String(), want) {
		t.Errorf("got\n%q\nwant prefix\n%q", b.String(), want)
	}
}

func TestResults(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*dbusapi.TPMConfig)
		row    string
		want   Result
	}{
		{"no lockout password", func(f *dbusapi.TPMConfig) { f.LockoutAuthSet = false }, "Lockout password", Fail},
		{"owner password", func(f *dbusapi.TPMConfig) { f.OwnerAuthSet = true }, "Owner password", Fail},
		{"protection off", func(f *dbusapi.TPMConfig) { f.LockoutInterval = 0 }, "Lockout limit", Fail},
		{"no tries", func(f *dbusapi.TPMConfig) { f.MaxAuthFail = 0 }, "Lockout limit", Fail},
		{"missing command", func(f *dbusapi.TPMConfig) { f.MissingCommands = []string{"PolicyNV"} }, "Commands", Fail},
		{"many tries", func(f *dbusapi.TPMConfig) { f.MaxAuthFail = 33 }, "Lockout limit", Warn},
		{"short interval", func(f *dbusapi.TPMConfig) { f.LockoutInterval = 1000 }, "Lockout limit", Warn},
		{"in lockout", func(f *dbusapi.TPMConfig) { f.InLockout = true }, "Wrong PINs", Warn},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := hardened
			c.change(&f)
			for _, got := range Check(f) {
				if got.Name != c.row {
					continue
				}

				if got.Result != c.want || got.Why == "" || got.Fix == "" {
					t.Errorf("%+v, want %s with why and fix", got, c.want)
				}

				return
			}

			t.Errorf("no row %q", c.row)
		})
	}
}

func TestDuration(t *testing.T) {
	for s, want := range map[uint32]string{0: "0s", 45: "45s", 600: "10m", 1000: "16m40s", 3600: "1h", 5400: "1h30m", 86400: "24h"} {
		if got := duration(s); got != want {
			t.Errorf("duration(%d) = %q, want %q", s, got, want)
		}
	}
}
