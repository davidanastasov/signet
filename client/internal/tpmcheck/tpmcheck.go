// Package tpmcheck judges how the TPM is set up for Signet and says how to fix
// what is wrong. It only reads; the fixes are commands for an administrator.
package tpmcheck

import (
	"fmt"
	"io"
	"strings"
	"time"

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

// Finding is one row of the report. Why, Fix and Note are only for problems.
type Finding struct {
	Name   string
	Result Result
	Value  string
	Why    string
	Fix    string
	Note   string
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
	out := []Finding{{Name: "TPM", Result: Info, Value: fmt.Sprintf("%s, firmware %d.%d.%d.%d, spec %d.%02d", f.Manufacturer,
		fw1>>16, fw1&0xffff, fw2>>16, fw2&0xffff, f.SpecRevision/100, f.SpecRevision%100)}}

	if len(f.MissingCommands) > 0 {
		out = append(out, Finding{
			Name: "Commands", Result: Fail, Value: "missing: " + strings.Join(f.MissingCommands, ", "),
			Why: "Signet cannot run on this TPM.", Fix: "a firmware update may add them",
		})
	} else {
		out = append(out, Finding{Name: "Commands", Result: OK, Value: "all that Signet needs"})
	}

	if f.OwnerAuthSet {
		out = append(out, Finding{
			Name: "Owner password", Result: Fail, Value: "set",
			Why:  "Signet makes its storage key and PIN counters with an empty owner password, so it cannot set PINs or make passkeys.",
			Fix:  "sudo tpm2_changeauth -c owner -p file:-",
			Note: "Type the current owner password; the new one is empty.",
		})
	} else {
		out = append(out, Finding{Name: "Owner password", Result: OK, Value: "empty, as Signet needs"})
	}

	if f.LockoutAuthSet {
		out = append(out, Finding{Name: "Lockout password", Result: OK, Value: "set; after a wrong one, the next try waits " + duration(f.LockoutRecovery)})
	} else {
		out = append(out, Finding{
			Name: "Lockout password", Result: Fail, Value: "not set",
			Why:  "Anyone with TPM access (root, or malware that became root) can reset the lockout and guess PINs without limit, and clear the TPM.",
			Fix:  "sudo tpm2_changeauth -c lockout file:-",
			Note: "Type a long random password and keep it off this machine (password manager, paper). If it is lost, only the firmware setup can clear the TPM, which destroys every key in it.",
		})
	}

	out = append(out, lockout(f)...)

	return out
}

// lockout judges the dictionary-attack settings and state.
func lockout(f dbusapi.TPMConfig) []Finding {
	tune := Finding{
		Name: "Lockout limit",
		Fix:  fmt.Sprintf("sudo tpm2_dictionarylockout -s -n %d -t %d -l 86400 -p file:-", maxTries, 2*minInterval),
		Note: "Needs the lockout password.",
	}
	switch {
	case f.LockoutInterval == 0:
		tune.Result, tune.Value = Fail, "off (interval 0)"
		tune.Why = "Wrong PINs are never counted: guessing is unlimited."

		return []Finding{tune}
	case f.MaxAuthFail == 0:
		tune.Result, tune.Value = Fail, "0 wrong PINs allowed"
		tune.Why = "The TPM is always in lockout: no PIN works."

		return []Finding{tune}
	}

	// Signet's own limit per user stops a guesser who goes through Signet, but
	// not root, who can reach the TPM directly: for root this is the limit.
	tune.Value = fmt.Sprintf("%d wrong PINs, then 1 more every %s", f.MaxAuthFail, duration(f.LockoutInterval))
	if f.MaxAuthFail > maxTries || f.LockoutInterval < minInterval {
		tune.Result = Warn
		tune.Why = fmt.Sprintf("Weaker than %d tries and 1 more per %s. Root bypasses Signet's own limit, so this is what stops a guesser.",
			maxTries, duration(minInterval))
	} else {
		tune = Finding{Name: tune.Name, Result: OK, Value: tune.Value}
	}

	out := []Finding{tune}

	if f.InLockout {
		out = append(out, Finding{
			Name: "Wrong PINs", Result: Warn, Value: "in lockout",
			Why: fmt.Sprintf("No PIN works until the TPM forgives a failure, within %s of running time.", duration(f.LockoutInterval)),
			Fix: "sudo tpm2_dictionarylockout -c -p file:-", Note: "Or wait. Needs the lockout password.",
		})
	} else {
		out = append(out, Finding{Name: "Wrong PINs", Result: Info, Value: fmt.Sprintf("%d of %d counted", f.LockoutCounter, f.MaxAuthFail)})
	}

	return out
}

// duration writes seconds briefly: 2h, 16m40s, 1h30m.
func duration(s uint32) string {
	d := (time.Duration(s) * time.Second).String()
	if s%60 == 0 && s > 0 {
		d = strings.TrimSuffix(d, "0s")
		if s%3600 == 0 {
			d = strings.TrimSuffix(d, "0m")
		}
	}

	return d
}

// ANSI colors for terminals.
const (
	reset = "\x1b[0m"
	dim   = "\x1b[2m"
	cyan  = "\x1b[36m"
)

var colors = map[Result]string{OK: "\x1b[32m", Info: dim, Warn: "\x1b[33m", Fail: "\x1b[1;31m"}

// Print writes the findings and a summary, in color if asked, and reports
// whether any failed.
func Print(w io.Writer, findings []Finding, color bool) (failed bool) {
	Rows(w, findings, color)
	fails, warns := Count(findings)
	switch {
	case fails > 0:
		_, _ = fmt.Fprintf(w, "\n%s\n", paint(color, colors[Fail], fmt.Sprintf("%d failed, %s", fails, plural(warns, "warning"))))
	case warns > 0:
		_, _ = fmt.Fprintf(w, "\n%s\n", paint(color, colors[Warn], plural(warns, "warning")))
	default:
		_, _ = fmt.Fprintf(w, "\n%s\n", paint(color, colors[OK], "all checks passed"))
	}

	return fails > 0
}

// Count counts the failed and warned findings.
func Count(findings []Finding) (fails, warns int) {
	for _, f := range findings {
		switch f.Result {
		case Fail:
			fails++
		case Warn:
			warns++
		}
	}

	return fails, warns
}

// Rows writes the findings as aligned rows, in color if asked.
func Rows(w io.Writer, findings []Finding, color bool) {
	width := 0
	for _, f := range findings {
		width = max(width, len(f.Name))
	}

	indent := strings.Repeat(" ", width+2+4+2)
	for _, f := range findings {
		_, _ = fmt.Fprintf(w, "%-*s  %s  %s\n", width, f.Name, paint(color, colors[f.Result], fmt.Sprintf("%-4s", f.Result)), f.Value)
		for _, line := range wrap(f.Why, 72) {
			_, _ = fmt.Fprintf(w, "%s%s\n", indent, line)
		}

		if f.Fix != "" {
			_, _ = fmt.Fprintf(w, "%s%s %s\n", indent, paint(color, cyan, "fix:"), f.Fix)
		}

		for _, line := range wrap(f.Note, 72) {
			_, _ = fmt.Fprintf(w, "%s     %s\n", indent, paint(color, dim, line))
		}
	}
}

func paint(color bool, c, s string) string {
	if !color {
		return s
	}

	return c + s + reset
}

// wrap breaks text into lines of at most width bytes, at spaces.
func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = ""
		}

		if line != "" {
			line += " "
		}

		line += word
	}

	if line != "" {
		lines = append(lines, line)
	}

	return lines
}

// plural writes a count and a noun.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}

	return fmt.Sprintf("%d %ss", n, noun)
}
