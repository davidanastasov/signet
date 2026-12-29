package tpm

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"davidanastasov.com/signet/authenticator/internal/tpmtest"
)

// lockWithKey sets up a lock and one key on a fresh software TPM.
func lockWithKey(t *testing.T, auth []byte) (*tpmtest.SWTPM, *TPM, *Lock, *Wrapped, [32]byte) {
	t.Helper()
	sw := tpmtest.Start(t)
	dev, err := New(sw.Path)
	if err != nil {
		t.Fatal(err)
	}

	l, err := dev.NewLock(auth)
	if err != nil {
		t.Fatal(err)
	}

	rp := sha256.Sum256([]byte("a.example"))
	key, _, err := dev.NewKey(l, rp, false)
	if err != nil {
		t.Fatal(err)
	}

	return sw, dev, l, key, rp
}

// Root, owner password empty, no PIN: the one thing it can do is delete E and
// define it again. That destroys the passkeys; it never opens them.
func TestAttackRecreateEpoch(t *testing.T) {
	auth := bytes.Repeat([]byte("a"), AuthSize)
	_, dev, l, key, rp := lockWithKey(t, auth)
	h := tpm2.TPMHandle(l.Handle)

	redefine := func(pub tpm2.TPMSNVPublic) {
		t.Helper()
		err := dev.withConn(func(conn transport.TPM) error {
			old, err := tpm2.NVReadPublic{NVIndex: h}.Execute(conn)
			if err != nil {
				return err
			}

			if err := undefine(conn, h, old.NVName); err != nil {
				return err
			}

			_, err = tpm2.NVDefineSpace{
				AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
				PublicInfo: tpm2.New2B(pub),
			}.Execute(conn)

			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}

	// increment runs the first increment and returns the new value.
	increment := func(sess func(transport.TPM) (tpm2.Session, func(), error)) uint64 {
		t.Helper()
		var v uint64
		err := dev.withConn(func(conn transport.TPM) error {
			auth, done, err := sess(conn)
			if err != nil {
				return err
			}
			defer done()
			if err := incrementWith(conn, h, auth); err != nil {
				return err
			}

			_, v, err = readEpoch(conn, h)

			return err
		})
		if err != nil {
			t.Fatal(err)
		}

		return v
	}

	// Defined again exactly as it was: anyone may increment it, and then its
	// name is E's again, but its value starts above k.
	same, err := epochNVPublic(h)
	if err != nil {
		t.Fatal(err)
	}

	redefine(same)
	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("E defined again, not incremented: want ErrLockInvalid, got %v", err)
	}

	if err := dev.CheckLock(l); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("E defined again, not incremented, CheckLock: want ErrLockInvalid, got %v", err)
	}

	asWas := increment(func(conn transport.TPM) (tpm2.Session, func(), error) {
		return policy(conn, nil, commandCode(conn, tpm2.TPMCCNVIncrement))
	})
	if asWas <= l.Epoch {
		t.Fatalf("E defined again reached the old epoch: %d <= %d", asWas, l.Epoch)
	}

	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("E defined again and incremented: want ErrLockInvalid, got %v", err)
	}

	if err := dev.CheckLock(l); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("E defined again and incremented, CheckLock: want ErrLockInvalid, got %v", err)
	}

	// Defined again with root's own rules: its name differs, and its value
	// starts above k too.
	mine := same
	mine.Attributes.PolicyWrite, mine.Attributes.AuthWrite = false, true
	redefine(mine)
	v := increment(func(transport.TPM) (tpm2.Session, func(), error) { return tpm2.PasswordAuth(nil), func() {}, nil })
	if v <= l.Epoch {
		t.Fatalf("root's counter reached the old epoch: %d <= %d", v, l.Epoch)
	}

	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("root's own counter: want ErrLockInvalid, got %v", err)
	}

	if err := dev.CheckLock(l); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("root's own counter, CheckLock: want ErrLockInvalid, got %v", err)
	}

	// Replaced by an ordinary index holding exactly k: the value matches, but
	// PolicyNV puts the index's real name in the session, and P_k fixes E's.
	plain := mine
	plain.Attributes.NT = tpm2.TPMNTOrdinary
	redefine(plain)
	err = dev.withConn(func(conn transport.TPM) error {
		_, err := tpm2.NVWrite{
			AuthHandle: tpm2.AuthHandle{Handle: h, Name: nvName(t, plain), Auth: tpm2.PasswordAuth(nil)},
			NVIndex:    tpm2.NamedHandle{Handle: h, Name: nvName(t, plain)},
			Data:       tpm2.TPM2BMaxNVBuffer{Buffer: binary.BigEndian.AppendUint64(nil, l.Epoch)},
		}.Execute(conn)
		if err != nil {
			return err
		}

		_, v, err := readEpoch(conn, h)
		if err == nil && v != l.Epoch {
			err = fmt.Errorf("wrote %d, read %d", l.Epoch, v)
		}

		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("ordinary index holding k: want ErrLockInvalid, got %v", err)
	}

	if err := dev.CheckLock(l); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("ordinary index holding k, CheckLock: want ErrLockInvalid, got %v", err)
	}

	fmt.Printf("EVAL\t6b-recreate-epoch\tdestroys only\tE deleted and defined again (as it was, value %d; with root's rules, value %d; both > epoch %d; as an ordinary index holding %d): the passkeys are lost, never opened\n", asWas, v, l.Epoch, l.Epoch)
}

// Anyone who reaches the TPM may increment E. That kills the lock, as deleting
// E does, but opens nothing: A cannot reach the new epoch without the PIN.
func TestAttackIncrementOnlyDestroys(t *testing.T) {
	auth := bytes.Repeat([]byte("a"), AuthSize)
	_, dev, l, key, rp := lockWithKey(t, auth)
	if err := dev.withConn(func(conn transport.TPM) error { return incrementEpoch(conn, tpm2.TPMHandle(l.Handle)) }); err != nil {
		t.Fatal(err)
	}

	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("after an outside increment: want ErrLockInvalid, got %v", err)
	}

	if err := dev.CheckLock(l); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("after an outside increment, CheckLock: want ErrLockInvalid, got %v", err)
	}

	fmt.Printf("EVAL\t6e-increment\tdestroys only\tE incremented by someone else, without the PIN: the lock dies, the passkeys are lost, never opened\n")
}

// nvName is the name an NV index with this public area has.
func nvName(t *testing.T, pub tpm2.TPMSNVPublic) tpm2.TPM2BName {
	t.Helper()
	name, err := tpm2.NVName(&pub)
	if err != nil {
		t.Fatal(err)
	}

	return *name
}

// Root wipes the lock and sets up one with a PIN of its own at the same
// handle. Each key's policy names the PIN object it was made with, which
// nobody can make again.
func TestAttackNewLockOldPasskeys(t *testing.T) {
	auth := bytes.Repeat([]byte("a"), AuthSize)
	rootPIN := bytes.Repeat([]byte("r"), AuthSize)
	_, dev, l, key, rp := lockWithKey(t, auth)
	if err := dev.DeleteLock(l); err != nil {
		t.Fatal(err)
	}

	mine, err := dev.NewLock(rootPIN)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := dev.Sign(mine, rootPIN, *key, rp, rp); !errors.Is(err, ErrPolicy) {
		t.Fatalf("old passkey, root's lock: want ErrPolicy, got %v", err)
	}

	fmt.Printf("EVAL\t6c-new-lock\tblocked\ta new lock with root's own PIN does not open passkeys made under the old one\n")
}

// The limit of the design: the epoch is checked when A is loaded, not when it
// is used. Root that loads A before a PIN change and keeps it in the TPM (here
// with ContextSave) can use the old PIN until the next reboot.
func TestAttackKeptLoaded(t *testing.T) {
	oldPIN := bytes.Repeat([]byte("a"), AuthSize)
	newPIN := bytes.Repeat([]byte("c"), AuthSize)
	sw, dev, l, key, rp := lockWithKey(t, oldPIN)

	var saved tpm2.TPMSContext
	var pinName tpm2.TPM2BName
	err := dev.withSRK(l.SRKName, func(s srk) error {
		return s.withPIN(l, func(a loaded) error {
			rsp, err := tpm2.ContextSave{SaveHandle: a.handle}.Execute(s.conn)
			if err == nil {
				saved, pinName = rsp.Context, a.name
			}

			return err
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	rotated, err := dev.Rotate(l, oldPIN, newPIN, func(*Pending) error { return nil })
	if err != nil {
		t.Fatal(err)
	}

	// Made after the change, so it names the same A.
	later, _, err := dev.NewKey(rotated, rp, false)
	if err != nil {
		t.Fatal(err)
	}

	signWithKept := func(pin []byte, key *Wrapped) error {
		return dev.withSRK(l.SRKName, func(s srk) error {
			rsp, err := tpm2.ContextLoad{Context: saved}.Execute(s.conn)
			if err != nil {
				return err
			}

			a := loaded{rsp.LoadedHandle, pinName}
			defer flush(s.conn, a.handle)

			return s.withObject(*key, func(kh tpm2.TPMHandle, kn tpm2.TPM2BName) error {
				sess, done, err := policy(s.conn, nil)
				if err != nil {
					return err
				}
				defer done()
				if err := s.proveSecret(sess, a, pin, rp[:]); err != nil {
					return err
				}

				_, err = tpm2.Sign{
					KeyHandle:  tpm2.AuthHandle{Handle: kh, Name: kn, Auth: sess},
					Digest:     tpm2.TPM2BDigest{Buffer: rp[:]},
					Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
				}.Execute(s.conn)

				return err
			})
		})
	}
	// The kept copy holds the PIN it had when saved: the new PIN and a wrong one fail.
	for _, pin := range [][]byte{newPIN, bytes.Repeat([]byte("x"), AuthSize)} {
		if err := signWithKept(pin, key); !errors.Is(err, ErrWrongPIN) {
			t.Fatalf("kept copy with PIN %q: want ErrWrongPIN, got %v", pin[:1], err)
		}
	}

	// With the old PIN it opens every key naming A, also one made after the change.
	for _, k := range []*Wrapped{key, later} {
		if err := signWithKept(oldPIN, k); err != nil {
			t.Fatalf("the documented limit no longer holds: %v", err)
		}
	}

	sw.Reboot(t)
	if err := signWithKept(oldPIN, key); err == nil {
		t.Fatal("the kept PIN object still signs after a reboot")
	}

	fmt.Printf("EVAL\t6d-kept-loaded\tworks until reboot (limit)\tA kept loaded (ContextSave) across a PIN change signs with the old PIN until the next reboot\n")
}
