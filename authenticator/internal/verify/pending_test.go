package verify

import (
	"errors"
	"testing"

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/tpmtest"
)

// A PIN change cut short is finished, or dropped, at the next use.
func TestPendingPINChange(t *testing.T) {
	const oldPIN, newPIN = "old-pin-1", "new-pin-2"
	for _, crashAfterIncrement := range []bool{false, true} {
		dev, err := tpm.New(tpmtest.Start(t).Path)
		if err != nil {
			t.Fatal(err)
		}
		st, err := store.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		v := NewVault(dev, st)
		if err := v.SetPIN(oldPIN); err != nil {
			t.Fatal(err)
		}
		rec, oldAuth, err := v.unlock(oldPIN)
		if err != nil {
			t.Fatal(err)
		}
		newAuth, err := derive(newPIN, rec.Salt, rec.Iterations)
		if err != nil {
			t.Fatal(err)
		}
		crash := errors.New("crash")
		_, err = dev.Rotate(&rec.Lock, oldAuth, newAuth, func(p *tpm.Pending) error {
			pending := *rec
			pending.Pending = &store.Pending{Pending: *p, Salt: rec.Salt, Iterations: rec.Iterations}
			if err := st.SaveLock(pending); err != nil {
				return err
			}
			if !crashAfterIncrement {
				return crash
			}
			return nil
		})
		if err != nil && !errors.Is(err, crash) {
			t.Fatal(err)
		}
		// The final lock was never saved: only the pending change is on disk.
		want, wrong := oldPIN, newPIN
		if crashAfterIncrement {
			want, wrong = newPIN, oldPIN
		}
		if err := v.CheckPIN(want); err != nil {
			t.Fatalf("crash after increment %v: %v", crashAfterIncrement, err)
		}
		if err := v.CheckPIN(wrong); !errors.Is(err, tpm.ErrWrongPIN) {
			t.Fatalf("crash after increment %v: want ErrWrongPIN, got %v", crashAfterIncrement, err)
		}
		if l, err := st.Lock(); err != nil || l.Pending != nil {
			t.Fatalf("pending change left: %+v, %v", l, err)
		}
	}
}
