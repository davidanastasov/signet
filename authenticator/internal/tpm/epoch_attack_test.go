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
	key, _, err := dev.NewKey(l, rp)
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
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](l.PIN.Public)
	if err != nil {
		t.Fatal(err)
	}
	pinName, err := tpm2.ObjectName(pub)
	if err != nil {
		t.Fatal(err)
	}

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

	// Defined again exactly as it was: nobody can write it, since incrementing
	// needs A, and A needs E == k to load.
	same, err := epochNVPublic(h, *pinName)
	if err != nil {
		t.Fatal(err)
	}
	redefine(same)
	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("E defined again as it was: want ErrLockInvalid, got %v", err)
	}

	// Defined again with root's own rules: root can increment it, but its
	// name differs and its value starts above k.
	mine := same
	mine.Attributes.PolicyWrite, mine.Attributes.AuthWrite = false, true
	redefine(mine)
	var v uint64
	err = dev.withConn(func(conn transport.TPM) error {
		if err := incrementEpoch(conn, h, tpm2.PasswordAuth(nil)); err != nil {
			return err
		}
		_, v, err = readEpoch(conn, h)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if v <= l.Epoch {
		t.Fatalf("root's counter reached the old epoch: %d <= %d", v, l.Epoch)
	}
	if _, err := dev.Sign(l, auth, *key, rp, rp); !errors.Is(err, ErrLockInvalid) {
		t.Fatalf("root's own counter: want ErrLockInvalid, got %v", err)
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
	fmt.Printf("EVAL\t6b-recreate-epoch\tdestroys only\tE deleted and defined again (as it was; with root's rules, value %d > epoch %d; as an ordinary index holding %d): the passkeys are lost, never opened\n", v, l.Epoch, l.Epoch)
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
	later, _, err := dev.NewKey(rotated, rp)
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
