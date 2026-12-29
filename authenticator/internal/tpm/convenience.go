package tpm

// Convenience mode (plan 3 in the thesis repo, docs/design.md):
//
//	C  convenience object under P_k: auth = 32 random hex digits, no DA, name fixed for life
//
// A passkey made for convenience names both A and C, so either value signs.
// Whoever holds C's value signs without the PIN; only the PIN gives C a new
// one or moves it to the next epoch. A PIN change does both, so a value
// captured earlier dies with the old parent.

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
)

// ErrStaleValue means C refused the value: it was replaced since.
var ErrStaleValue = errors.New("convenience value is no longer valid")

// NewValue returns a fresh authorization value for C. Hex, because it must not
// contain zero bytes (checkAuth); 128 bits.
func NewValue() ([]byte, error) {
	raw := make([]byte, AuthSize/2)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}

	return []byte(hex.EncodeToString(raw)), nil
}

func nameOf(w Wrapped) (*tpm2.TPM2BName, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](w.Public)
	if err != nil {
		return nil, fmt.Errorf("parse object: %w", err)
	}

	return tpm2.ObjectName(pub)
}

// convBranches: C can be moved or given a new value, both with A's PIN and
// never with C's own value.
func (l *Lock) convBranches() (tpm2.TPMLDigest, error) {
	var out tpm2.TPMLDigest
	a, err := nameOf(l.PIN)
	if err != nil {
		return out, err
	}

	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCDuplicate, tpm2.TPMCCObjectChangeAuth} {
		d, err := policyDigest(tpm2.PolicyCommandCode{Code: cc}, tpm2.PolicySecret{AuthHandle: tpm2.NamedHandle{Name: *a}})
		if err != nil {
			return out, err
		}

		out.Digests = append(out.Digests, tpm2.TPM2BDigest{Buffer: d})
	}

	return out, nil
}

// keyBranches: a convenience passkey signs with A or with C, for one site.
func (l *Lock) keyBranches(policyRef [32]byte) (tpm2.TPMLDigest, error) {
	var out tpm2.TPMLDigest
	if l.Conv == nil {
		return out, errors.New("the lock has no convenience object")
	}

	for _, w := range []Wrapped{l.PIN, *l.Conv} {
		d, err := secretPolicy(w, policyRef)
		if err != nil {
			return out, err
		}

		out.Digests = append(out.Digests, tpm2.TPM2BDigest{Buffer: d})
	}

	return out, nil
}

// convSession proves A's PIN for one of C's branches. The proof stays in the
// session, so A can be flushed before C is loaded.
func (s srk) convSession(l *Lock, a loaded, auth []byte, cc tpm2.TPMCC) (tpm2.Session, func(), error) {
	branches, err := l.convBranches()
	if err != nil {
		return nil, nil, err
	}

	return policy(s.conn, []tpm2.AuthOption{tpm2.Salted(s.handle, s.pub)}, commandCode(s.conn, cc),
		func(sess tpm2.Session) error { return s.proveSecret(sess, a, auth, nil) },
		func(sess tpm2.Session) error {
			_, err := tpm2.PolicyOr{PolicySession: sess.Handle(), PHashList: branches}.Execute(s.conn)
			return err
		})
}

// newConv creates C under the loaded P_k, with a value nobody keeps.
func (s srk) newConv(l *Lock, p loaded) (*Wrapped, error) {
	branches, err := l.convBranches()
	if err != nil {
		return nil, err
	}

	policy, err := policyDigest(tpm2.PolicyOr{PHashList: branches})
	if err != nil {
		return nil, err
	}

	tmpl, err := pinTemplate()
	if err != nil {
		return nil, err
	}

	tmpl.ObjectAttributes.NoDA = true // 128 random bits: failures must not spend the PIN's tries
	tmpl.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy}
	value, err := NewValue()
	if err != nil {
		return nil, err
	}

	seal := make([]byte, 32) // never used, as in A
	if _, err := rand.Read(seal); err != nil {
		return nil, err
	}

	sess, done, err := epochSession(s.conn, l, l.Epoch, tpm2.Salted(s.handle, s.pub), tpm2.AESEncryption(128, tpm2.EncryptIn))
	if err != nil {
		return nil, err
	}
	defer done()
	rsp, err := tpm2.Create{
		ParentHandle: p.auth(sess),
		InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
			UserAuth: tpm2.TPM2BAuth{Buffer: value},
			Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: seal}),
		}},
		InPublic: tpm2.New2B(tmpl),
	}.Execute(s.conn)
	if err != nil {
		return nil, fmt.Errorf("create convenience object: %w", mapEpochError(err))
	}

	return &Wrapped{Private: rsp.OutPrivate.Buffer, Public: rsp.OutPublic.Bytes()}, nil
}

// setValue gives C a new value under the loaded P_k, with a session from convSession.
func (s srk) setValue(l *Lock, p loaded, c Wrapped, sess tpm2.Session, value []byte) (*Wrapped, error) {
	o, err := loadInEpoch(s.conn, p, l, l.Epoch, c)
	if err != nil {
		return nil, err
	}
	defer flush(s.conn, o.handle)

	var out *Wrapped
	// A second session hides the value on the TPM bus: encrypting with the first
	// one would need C's old value, which nobody may have.
	err = s.withSession(nil, func(enc tpm2.Session) error {
		rsp, err := tpm2.ObjectChangeAuth{
			ObjectHandle: o.auth(sess),
			ParentHandle: p.named(),
			NewAuth:      tpm2.TPM2BAuth{Buffer: value},
		}.Execute(s.conn, enc)
		if err != nil {
			return fmt.Errorf("change convenience value: %w", mapError(err))
		}

		out = &Wrapped{Private: rsp.OutPrivate.Buffer, Public: c.Public}

		return nil
	}, tpm2.AESEncryption(128, tpm2.EncryptIn))

	return out, err
}

// Arm gives C a new value, creating C if the lock has none yet. It takes the
// PIN's authorization value and returns the lock to save. The epoch stays.
func (t *TPM) Arm(l *Lock, auth, value []byte) (*Lock, error) {
	if err := errors.Join(checkAuth(auth), checkAuth(value)); err != nil {
		return nil, err
	}

	out := *l
	err := t.withSRK(l.SRKName, func(s srk) error {
		var sess tpm2.Session
		var done func()
		err := s.withPIN(l, func(a loaded) (err error) {
			sess, done, err = s.convSession(l, a, auth, tpm2.TPMCCObjectChangeAuth)
			return err
		})
		if err != nil {
			return err
		}

		defer done()

		p, err := s.load(l.Parent)
		if err != nil {
			return err
		}
		defer flush(s.conn, p.handle)

		c := l.Conv
		if c == nil {
			if c, err = s.newConv(l, p); err != nil {
				return err
			}
		}

		out.Conv, err = s.setValue(l, p, *c, sess, value)

		return err
	})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// moveConv gives C a value nobody keeps and duplicates it to the next parent,
// with sessions that A's PIN has already authorized.
func (s srk) moveConv(l *Lock, next Wrapped, change, move tpm2.Session) (*tpm2.DuplicateResponse, error) {
	value, err := NewValue()
	if err != nil {
		return nil, err
	}

	p, err := s.load(l.Parent)
	if err != nil {
		return nil, err
	}

	var c loaded
	changed, err := s.setValue(l, p, *l.Conv, change, value)
	if err == nil {
		c, err = loadInEpoch(s.conn, p, l, l.Epoch, *changed)
	}

	flush(s.conn, p.handle)
	if err != nil {
		return nil, err
	}
	defer flush(s.conn, c.handle)

	nextParent, err := s.load(next)
	if err != nil {
		return nil, err
	}
	defer flush(s.conn, nextParent.handle)

	return s.duplicate(c, nextParent, move)
}

// AllowsConvenience reports whether a key can also be used through C. Like
// KeyMatches it only reads the public area; the TPM decides when the key is used.
func AllowsConvenience(l *Lock, key Wrapped, policyRef [32]byte) bool {
	policy, err := keyPolicy(l, policyRef, true)
	return err == nil && keyHasPolicy(key, policy)
}

// SignConvenient is Sign through C and its value instead of the PIN. The TPM
// refuses it (ErrPolicy) for a key that names only the PIN object.
func (t *TPM) SignConvenient(l *Lock, value []byte, key Wrapped, policyRef, digest [32]byte) ([]byte, error) {
	if l.Conv == nil {
		return nil, ErrStaleValue
	}

	der, err := t.signWith(l, *l.Conv, value, key, policyRef, digest)
	if errors.Is(err, tpm2.TPMRCBadAuth) { // never a wrong PIN
		return nil, ErrStaleValue
	}

	return der, err
}

func keyHasPolicy(key Wrapped, policy []byte) bool {
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](key.Public)
	if err != nil {
		return false
	}

	want := keyTemplate(policy)

	return pub.Type == want.Type && pub.NameAlg == want.NameAlg &&
		pub.ObjectAttributes == want.ObjectAttributes &&
		bytes.Equal(pub.AuthPolicy.Buffer, policy)
}
