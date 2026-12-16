// Command latency times the TPM operations on the TPM named by TPM_PATH
// (or the machine's only TPM).
//
// On a real TPM this creates only transient objects and makes no wrong PIN
// guesses. The TPM itself may write its "PIN-protected object was used" flag once
// per boot, as it does for every dictionary-attack protected object.
package main

import (
	"bytes"
	"crypto/sha256"
	"flag"
	"fmt"
	"os"
	"slices"
	"time"

	"davidanastasov.com/signet/authenticator/internal/tpm"
)

func main() {
	n := flag.Int("n", 30, "repetitions")
	flag.Parse()
	if err := run(*n); err != nil {
		fmt.Fprintln(os.Stderr, "latency:", err)
		os.Exit(1)
	}
}

func run(n int) error {
	dev, err := tpm.New(os.Getenv("TPM_PATH"))
	if err != nil {
		return err
	}
	auth := bytes.Repeat([]byte("x"), tpm.AuthSize)
	rp := sha256.Sum256([]byte("latency.example"))
	var pin *tpm.PINObject
	var key *tpm.Wrapped
	steps := []struct {
		name string
		fn   func() error
	}{
		{"create PIN object", func() (err error) { pin, err = dev.NewPIN(auth); return }},
		{"check PIN", func() error { return dev.CheckPIN(pin, auth) }},
		{"create key", func() (err error) { key, _, err = dev.NewKey(pin, rp); return }},
		{"sign (PIN proof + signature)", func() error { _, err := dev.Sign(pin, auth, *key, rp, rp); return err }},
	}
	fmt.Printf("TPM %s, %d runs\n\n| operation | median ms | max ms |\n| --- | --- | --- |\n", dev.Path(), n)
	for _, s := range steps {
		var times []time.Duration
		for range n {
			start := time.Now()
			if err := s.fn(); err != nil {
				return fmt.Errorf("%s: %w", s.name, err)
			}
			times = append(times, time.Since(start))
		}
		slices.Sort(times)
		ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
		fmt.Printf("| %s | %.1f | %.1f |\n", s.name, ms(times[n/2]), ms(times[n-1]))
	}
	return nil
}
