// Package tpmcheck judges how the TPM is set up for Signet and says how to fix
// what is wrong. It only reads; the fixes are commands for an administrator.
package tpmcheck

import (
	"fmt"
	"io"
	"strings"

	"davidanastasov.com/signet/dbusapi"
)

// Result is how a finding counts.
type Result string

const (
	OK   Result = "ok"
	Info Result = "info"
	Warn Result = "warn"
	Fail Result = "FAIL"
)

// Finding is one line of the report.
type Finding struct {
	Result Result
	Text   string
	Fix    string
}

// Thresholds past which the lockout settings earn a warning: 32 tries and one
// forgiven per hour leave a 6-digit PIN about 114 years.
const (
	maxTries    = 32
	minInterval = 3600
)

// Check judges the facts the service reports.
func Check(f dbusapi.TPMConfig) []Finding {
	fw1, fw2 := uint32(f.FirmwareVersion>>32), uint32(f.FirmwareVersion) //nolint:gosec // halves of 64 bits
	out := []Finding{{Info, fmt.Sprintf("TPM 2.0 by %s, firmware %d.%d.%d.%d, spec %d.%02d", f.Manufacturer,
		fw1>>16, fw1&0xffff, fw2>>16, fw2&0xffff, f.SpecRevision/100, f.SpecRevision%100), ""}}

	if len(f.MissingCommands) > 0 {
		out = append(out, Finding{Fail, "the TPM lacks commands Signet needs: " + strings.Join(f.MissingCommands, ", "),
			"a firmware update may add them; until then Signet cannot run on this TPM"})
	}

	if f.LockoutAuthSet {
		out = append(out, Finding{OK, "lockout password set: without it nobody can reset the lockout or clear the TPM from the OS", ""})
	} else {
		out = append(out, Finding{Fail,
			"no lockout password: anyone with TPM access (root, or malware that became root) can reset the lockout and guess PINs without limit, and clear the TPM",
			"sudo tpm2_changeauth -c lockout file:-    type a long random password and keep it off this machine (password manager, paper). " +
				"If it is lost, only the firmware setup can clear the TPM, which destroys every key in it"})
	}

	if f.OwnerAuthSet {
		out = append(out, Finding{Fail,
			"owner password set: Signet makes its storage key and PIN counters under the owner hierarchy with an empty password, so it cannot set PINs or make passkeys",
			"sudo tpm2_changeauth -c owner -p file:-    type the current owner password; the new one is empty"})
	} else {
		out = append(out, Finding{OK, "owner password empty, as Signet needs", ""})
	}

	out = append(out, lockout(f)...)

	if f.DisableClear {
		out = append(out, Finding{Info, "clearing from the OS is forbidden (disableClear); the firmware setup can still clear", ""})
	} else {
		out = append(out, Finding{Info, "the lockout password can clear the TPM from the OS (disableClear is off)", ""})
	}
	if f.PlatformEnabled {
		out = append(out, Finding{Info, "platform hierarchy enabled: normal, the firmware holds its password", ""})
	} else {
		out = append(out, Finding{Info, "platform hierarchy disabled until the next boot", ""})
	}
	return out
}

// lockout judges the dictionary-attack settings and state.
func lockout(f dbusapi.TPMConfig) []Finding {
	tune := fmt.Sprintf("sudo tpm2_dictionarylockout -s -n %d -t %d -l 86400 -p file:-    needs the lockout password", maxTries, 2*minInterval)
	switch {
	case f.LockoutInterval == 0:
		return []Finding{{Fail, "dictionary-attack protection is off (interval 0): wrong PINs are never counted, guessing is unlimited", tune}}
	case f.MaxAuthFail == 0:
		return []Finding{{Fail, "the TPM allows 0 wrong tries: it is always in lockout and no PIN works", tune}}
	}

	// Signet's own limit per user stops a guesser who goes through Signet, but
	// not root, who can reach the TPM directly: for root this is the limit.
	guess := fmt.Sprintf("%d wrong PINs, then one more every %s", f.MaxAuthFail, duration(uint64(f.LockoutInterval)))
	var out []Finding
	if f.MaxAuthFail > maxTries || f.LockoutInterval < minInterval {
		out = append(out, Finding{Warn, guess, tune})
	} else {
		out = append(out, Finding{OK, guess, ""})
	}
	out = append(out, Finding{Info, "after a wrong lockout password, the next try waits " + duration(uint64(f.LockoutRecovery)), ""})

	if f.InLockout {
		out = append(out, Finding{Warn, fmt.Sprintf("the TPM is in lockout: no PIN works until it forgives a failure, within %s of running time",
			duration(uint64(f.LockoutInterval))), "wait, or: sudo tpm2_dictionarylockout -c -p file:-    needs the lockout password"})
	} else {
		out = append(out, Finding{Info, fmt.Sprintf("%d of %d wrong tries counted now", f.LockoutCounter, f.MaxAuthFail), ""})
	}
	return out
}

// duration writes seconds in the largest whole unit.
func duration(s uint64) string {
	switch {
	case s == 0:
		return "0s"
	case s%86400 == 0:
		return fmt.Sprintf("%dd", s/86400)
	case s%3600 == 0:
		return fmt.Sprintf("%dh", s/3600)
	case s%60 == 0:
		return fmt.Sprintf("%dm", s/60)
	}
	return fmt.Sprintf("%ds", s)
}

// Print writes the findings and reports whether any failed.
func Print(w io.Writer, findings []Finding) (failed bool) {
	for _, f := range findings {
		_, _ = fmt.Fprintf(w, "%-5s %s\n", f.Result, f.Text)
		if f.Fix != "" {
			_, _ = fmt.Fprintf(w, "      fix: %s\n", f.Fix)
		}
		failed = failed || f.Result == Fail
	}
	return failed
}
