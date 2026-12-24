package tpm

// The epoch lock (plan 1 in the thesis repo, docs/design.md):
//
//	E    NV counter, one per user: k. Only goes up, even if deleted and defined again.
//	P_k  storage key under the SRK: a parent only while E == k (PolicyNV)
//	A    PIN object under P_k: auth = PIN, DA-protected, name fixed for life
//
// A PIN change moves A to P_{k+1} and increments E: every older copy of A sits
// under a parent that can never be used again. Moving A and changing its PIN
// need the PIN. Anyone may increment E, as anyone who reaches the TPM may
// delete it while the owner password is empty: either only destroys the lock.

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// ErrLockInvalid means the user's lock can never be used again: its epoch
// counter was deleted, defined again, or moved past the lock's epoch.
var ErrLockInvalid = errors.New("the PIN lock is no longer valid")

// The block of NV indices Signet may define, one epoch counter per user.
const (
	EpochFirst tpm2.TPMHandle = 0x01A00000
	EpochLast  tpm2.TPMHandle = 0x01A0FFFF
)

// Lock is everything outside the TPM that checking the PIN needs.
type Lock struct {
	// SRKName pins the storage key seen when the lock was made. A TPM that
	// shows us a different one is a different TPM, or something in between.
	SRKName   []byte  `json:"srkName"`
	Handle    uint32  `json:"handle"`    // E's NV index
	EpochName []byte  `json:"epochName"` // E's name once written
	Epoch     uint64  `json:"epoch"`     // k
	Parent    Wrapped `json:"parent"`    // P_k, under the SRK
	PIN       Wrapped `json:"pin"`       // A, under P_k
	// Conv is C, under P_k: nil until convenience is first turned on, then kept
	// for good, because passkeys name it (convenience.go).
	Conv *Wrapped `json:"conv"`
}

// Pending is a rotation saved before E is incremented: A, and C if there is
// one, moved to P_{k+1} but not yet imported. Complete finishes it.
type Pending struct {
	Epoch     uint64  `json:"epoch"`  // k+1
	Parent    Wrapped `json:"parent"` // P_{k+1}
	Duplicate []byte  `json:"duplicate"`
	Seed      []byte  `json:"seed"`

	ConvDuplicate []byte `json:"convDuplicate"`
	ConvSeed      []byte `json:"convSeed"`
}

// loaded is an object in the TPM.
type loaded struct {
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
}

func (o loaded) named() tpm2.NamedHandle { return tpm2.NamedHandle{Handle: o.handle, Name: o.name} }
func (o loaded) auth(s tpm2.Session) tpm2.AuthHandle {
	return tpm2.AuthHandle{Handle: o.handle, Name: o.name, Auth: s}
}

func (s srk) loaded() loaded { return loaded{s.handle, s.name} }

// ---- policies and templates ----

func policyDigest(cmds ...tpm2.PolicyCommand) ([]byte, error) {
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		return nil, err
	}

	for _, c := range cmds {
		if err := c.Update(calc); err != nil {
			return nil, err
		}
	}

	return calc.Hash().Digest, nil
}

// pinPolicyBranches: A can be moved or have its PIN changed, both with the PIN itself.
func pinPolicyBranches() (tpm2.TPMLDigest, error) {
	var out tpm2.TPMLDigest
	for _, cc := range []tpm2.TPMCC{tpm2.TPMCCDuplicate, tpm2.TPMCCObjectChangeAuth} {
		d, err := policyDigest(tpm2.PolicyCommandCode{Code: cc}, tpm2.PolicyAuthValue{})
		if err != nil {
			return out, err
		}

		out.Digests = append(out.Digests, tpm2.TPM2BDigest{Buffer: d})
	}

	return out, nil
}

func pinTemplate() (tpm2.TPMTPublic, error) {
	branches, err := pinPolicyBranches()
	if err != nil {
		return tpm2.TPMTPublic{}, err
	}

	policy, err := policyDigest(tpm2.PolicyOr{PHashList: branches})

	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			// FixedTPM and FixedParent clear: it moves to a new parent every epoch.
			UserWithAuth:    true, // the PIN is proven with its auth value
			AdminWithPolicy: true, // moving it or changing the PIN only by policy
			NoDA:            false,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
	}, err
}

// epochIs is the policy command E == k.
func (l *Lock) epochIs(k uint64) tpm2.PolicyNV {
	return tpm2.PolicyNV{
		NVIndex:   tpm2.NamedHandle{Handle: tpm2.TPMHandle(l.Handle), Name: tpm2.TPM2BName{Buffer: l.EpochName}},
		OperandB:  tpm2.TPM2BOperand{Buffer: binary.BigEndian.AppendUint64(nil, k)},
		Operation: tpm2.TPMEOEq,
	}
}

// lockParentTemplate is P_k: anyone may load it; a parent only while E == k.
func (l *Lock) lockParentTemplate(k uint64) (tpm2.TPMTPublic, error) {
	policy, err := policyDigest(l.epochIs(k))
	p := tpm2.ECCSRKTemplate
	p.ObjectAttributes.UserWithAuth = false
	p.ObjectAttributes.AdminWithPolicy = true
	p.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy}

	return p, err
}

// epochNVPublic is E: incremented and read by anyone. Not ORDERLY: an orderly
// counter jumps forward after a power cut, which would kill the current parent.
func epochNVPublic(h tpm2.TPMHandle) (tpm2.TPMSNVPublic, error) {
	policy, err := policyDigest(tpm2.PolicyCommandCode{Code: tpm2.TPMCCNVIncrement})
	return tpm2.TPMSNVPublic{
		NVIndex: h,
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			NT:          tpm2.TPMNTCounter,
			PolicyWrite: true, // through the policy, which allows only NV_Increment
			AuthRead:    true, // empty auth value: anyone may read it
			NoDA:        true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		DataSize:   8,
	}, err
}

// ---- sessions ----

// policy starts a policy session and runs steps on it. The caller calls done.
func policy(conn transport.TPM, opts []tpm2.AuthOption, steps ...func(tpm2.Session) error) (tpm2.Session, func(), error) {
	sess, done, err := tpm2.PolicySession(conn, tpm2.TPMAlgSHA256, 16, opts...)
	if err != nil {
		return nil, nil, fmt.Errorf("start policy session: %w", err)
	}

	for _, step := range steps {
		if err := step(sess); err != nil {
			_ = done()
			return nil, nil, err
		}
	}

	return sess, func() { _ = done() }, nil
}

func commandCode(conn transport.TPM, cc tpm2.TPMCC) func(tpm2.Session) error {
	return func(sess tpm2.Session) error {
		_, err := tpm2.PolicyCommandCode{PolicySession: sess.Handle(), Code: cc}.Execute(conn)
		return err
	}
}

// pinSession proves A's PIN for one of its branches (Duplicate or ObjectChangeAuth).
func (s srk) pinSession(auth []byte, cc tpm2.TPMCC, opts ...tpm2.AuthOption) (tpm2.Session, func(), error) {
	branches, err := pinPolicyBranches()
	if err != nil {
		return nil, nil, err
	}

	opts = append(opts, tpm2.Auth(auth), tpm2.Salted(s.handle, s.pub))

	return policy(s.conn, opts, commandCode(s.conn, cc),
		func(sess tpm2.Session) error {
			_, err := tpm2.PolicyAuthValue{PolicySession: sess.Handle()}.Execute(s.conn)
			return err
		},
		func(sess tpm2.Session) error {
			_, err := tpm2.PolicyOr{PolicySession: sess.Handle(), PHashList: branches}.Execute(s.conn)
			return err
		})
}

// proveSecret runs PolicySecret on a loaded A with its PIN, in a salted HMAC session.
func (s srk) proveSecret(sess tpm2.Session, a loaded, auth, ref []byte) error {
	err := s.withSession(auth, func(hmac tpm2.Session) error {
		_, err := tpm2.PolicySecret{
			AuthHandle:    a.auth(hmac),
			PolicySession: sess.Handle(),
			NonceTPM:      sess.NonceTPM(), // only valid for this session
			PolicyRef:     tpm2.TPM2BNonce{Buffer: ref},
		}.Execute(s.conn)

		return err
	})
	if err != nil {
		return fmt.Errorf("prove PIN: %w", mapError(err))
	}

	return nil
}

// epochSession proves E == k.
func epochSession(conn transport.TPM, l *Lock, k uint64, opts ...tpm2.AuthOption) (tpm2.Session, func(), error) {
	sess, done, err := policy(conn, opts, func(sess tpm2.Session) error {
		cmd := l.epochIs(k)
		cmd.AuthHandle = tpm2.AuthHandle{Handle: tpm2.TPMHandle(l.Handle), Name: tpm2.TPM2BName{Buffer: l.EpochName}, Auth: tpm2.PasswordAuth(nil)}
		cmd.PolicySession = sess.Handle()
		_, err := cmd.Execute(conn)

		return err
	})
	if err != nil {
		return nil, nil, fmt.Errorf("check epoch: %w", mapEpochError(err))
	}

	return sess, done, nil
}

// mapEpochError reports a lock that can never work again as ErrLockInvalid.
func mapEpochError(err error) error {
	for _, rc := range []tpm2.TPMRC{tpm2.TPMRCPolicy, tpm2.TPMRCPolicyFail, tpm2.TPMRCHandle, tpm2.TPMRCNVUninitialized} {
		if errors.Is(err, rc) {
			return fmt.Errorf("%w (%w)", ErrLockInvalid, err)
		}
	}

	return mapLoadError(err)
}

// ---- objects ----

func loadUnder(conn transport.TPM, parent tpm2.AuthHandle, w Wrapped) (loaded, error) {
	rsp, err := tpm2.Load{
		ParentHandle: parent,
		InPrivate:    tpm2.TPM2BPrivate{Buffer: w.Private},
		InPublic:     tpm2.BytesAs2B[tpm2.TPMTPublic](w.Public),
	}.Execute(conn)
	if err != nil {
		return loaded{}, err
	}

	return loaded{rsp.ObjectHandle, rsp.Name}, nil
}

// load loads a wrapped object under the SRK. The caller flushes it.
func (s srk) load(w Wrapped) (loaded, error) {
	o, err := loadUnder(s.conn, s.loaded().auth(tpm2.PasswordAuth(nil)), w)
	if err != nil {
		return o, fmt.Errorf("load: %w", mapLoadError(err))
	}

	return o, nil
}

// loadInEpoch loads a child of P_k, proving E == k. The caller flushes it.
func loadInEpoch(conn transport.TPM, parent loaded, l *Lock, k uint64, w Wrapped) (loaded, error) {
	sess, done, err := epochSession(conn, l, k)
	if err != nil {
		return loaded{}, err
	}
	defer done()
	o, err := loadUnder(conn, parent.auth(sess), w)
	if err != nil {
		return o, fmt.Errorf("load lock object: %w", mapEpochError(err))
	}

	return o, nil
}

// withPIN runs fn with A loaded: only while E == k. Only A stays loaded.
func (s srk) withPIN(l *Lock, fn func(loaded) error) error { return s.withChild(l, l.PIN, fn) }

// withChild runs fn with a child of P_k loaded, A or C.
func (s srk) withChild(l *Lock, w Wrapped, fn func(loaded) error) error {
	p, err := s.load(l.Parent)
	if err != nil {
		return err
	}

	o, err := loadInEpoch(s.conn, p, l, l.Epoch, w)
	flush(s.conn, p.handle)
	if err != nil {
		return err
	}
	defer flush(s.conn, o.handle)

	return fn(o)
}

// newParent creates P_k under the SRK.
func (s srk) newParent(l *Lock, k uint64) (Wrapped, error) {
	tmpl, err := l.lockParentTemplate(k)
	if err != nil {
		return Wrapped{}, err
	}

	rsp, err := tpm2.Create{
		ParentHandle: s.loaded().auth(tpm2.PasswordAuth(nil)),
		InPublic:     tpm2.New2B(tmpl),
	}.Execute(s.conn)
	if err != nil {
		return Wrapped{}, fmt.Errorf("create lock parent: %w", mapError(err))
	}

	return Wrapped{Private: rsp.OutPrivate.Buffer, Public: rsp.OutPublic.Bytes()}, nil
}

// moveTo duplicates A to a new parent, with the PIN.
func (s srk) moveTo(a, parent loaded, auth []byte) (*tpm2.DuplicateResponse, error) {
	sess, done, err := s.pinSession(auth, tpm2.TPMCCDuplicate)
	if err != nil {
		return nil, err
	}
	defer done()

	return s.duplicate(a, parent, sess)
}

// duplicate moves A or C to a new parent, with a session that authorizes it.
func (s srk) duplicate(o, parent loaded, sess tpm2.Session) (*tpm2.DuplicateResponse, error) {
	rsp, err := tpm2.Duplicate{
		ObjectHandle:    o.auth(sess),
		NewParentHandle: parent.named(),
		Symmetric:       tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
	}.Execute(s.conn)
	if err != nil {
		return nil, fmt.Errorf("move lock object: %w", mapError(err))
	}

	return rsp, nil
}

// finish imports the moved A and C under P_{k+1}, which E must already allow.
func (s srk) finish(l *Lock, pending *Pending, parent loaded) (*Lock, error) {
	out := *l
	out.Epoch, out.Parent = pending.Epoch, pending.Parent
	var err error
	if out.PIN, err = s.importInEpoch(l, pending, parent, l.PIN.Public, pending.Duplicate, pending.Seed); err != nil {
		return nil, err
	}

	if l.Conv != nil {
		c, err := s.importInEpoch(l, pending, parent, l.Conv.Public, pending.ConvDuplicate, pending.ConvSeed)
		if err != nil {
			return nil, err
		}

		out.Conv = &c
	}

	return &out, nil
}

func (s srk) importInEpoch(l *Lock, pending *Pending, parent loaded, public, duplicate, seed []byte) (Wrapped, error) {
	sess, done, err := epochSession(s.conn, l, pending.Epoch)
	if err != nil {
		return Wrapped{}, err
	}
	defer done()
	rsp, err := tpm2.Import{
		ParentHandle: parent.auth(sess),
		ObjectPublic: tpm2.BytesAs2B[tpm2.TPMTPublic](public),
		Duplicate:    tpm2.TPM2BPrivate{Buffer: duplicate},
		InSymSeed:    tpm2.TPM2BEncryptedSecret{Buffer: seed},
		Symmetric:    tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
	}.Execute(s.conn)
	if err != nil {
		return Wrapped{}, fmt.Errorf("import lock object: %w", mapEpochError(err))
	}

	return Wrapped{Private: rsp.OutPrivate.Buffer, Public: public}, nil
}

// ---- E ----

// freeEpochHandle returns the lowest NV index of the block that is not defined.
func freeEpochHandle(conn transport.TPM) (tpm2.TPMHandle, error) {
	next := EpochFirst
	for {
		rsp, err := tpm2.GetCapability{Capability: tpm2.TPMCapHandles, Property: uint32(next), PropertyCount: 64}.Execute(conn)
		if err != nil {
			return 0, fmt.Errorf("list NV indices: %w", err)
		}

		list, err := rsp.CapabilityData.Data.Handles()
		if err != nil {
			return 0, err
		}

		for _, h := range list.Handle { // ascending, from next on
			if h != next {
				break
			}

			next++
		}

		if next > EpochLast {
			return 0, errors.New("no free NV index for an epoch counter")
		}

		if len(list.Handle) == 0 || list.Handle[len(list.Handle)-1] >= next || !rsp.MoreData {
			return next, nil
		}
	}
}

// readEpoch returns E's name and value.
func readEpoch(conn transport.TPM, h tpm2.TPMHandle) (tpm2.TPM2BName, uint64, error) {
	pub, err := tpm2.NVReadPublic{NVIndex: h}.Execute(conn)
	if err != nil {
		return tpm2.TPM2BName{}, 0, fmt.Errorf("read epoch: %w", mapEpochError(err))
	}

	rsp, err := tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: h, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: h, Name: pub.NVName},
		Size:       8,
	}.Execute(conn)
	if err != nil {
		return pub.NVName, 0, fmt.Errorf("read epoch: %w", mapEpochError(err))
	}

	return pub.NVName, binary.BigEndian.Uint64(rsp.Data.Buffer), nil
}

// incrementEpoch increments E through its policy.
func incrementEpoch(conn transport.TPM, h tpm2.TPMHandle) error {
	sess, done, err := policy(conn, nil, commandCode(conn, tpm2.TPMCCNVIncrement))
	if err != nil {
		return err
	}
	defer done()

	return incrementWith(conn, h, sess)
}

// incrementWith increments the counter at h with the given authorization.
func incrementWith(conn transport.TPM, h tpm2.TPMHandle, sess tpm2.Session) error {
	pub, err := tpm2.NVReadPublic{NVIndex: h}.Execute(conn)
	if err != nil {
		return fmt.Errorf("increment epoch: %w", mapEpochError(err))
	}

	_, err = tpm2.NVIncrement{
		AuthHandle: tpm2.AuthHandle{Handle: h, Name: pub.NVName, Auth: sess},
		NVIndex:    tpm2.NamedHandle{Handle: h, Name: pub.NVName},
	}.Execute(conn)
	if err != nil {
		return fmt.Errorf("increment epoch: %w", mapEpochError(err))
	}

	return nil
}

// undefine deletes an NV index, with the empty owner authorization.
func undefine(conn transport.TPM, h tpm2.TPMHandle, name tpm2.TPM2BName) error {
	_, err := tpm2.NVUndefineSpace{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: h, Name: name},
	}.Execute(conn)

	return err
}

// ---- operations ----

// NewLock sets up a lock whose PIN object has the given authorization value:
// E (one NV index in the block), P_k0, and A created under P_k0. No copy of A
// exists outside an epoch. A has DA protection on, which makes the TPM count
// wrong PINs; its sealed data is random and never used.
func (t *TPM) NewLock(auth []byte) (*Lock, error) {
	if err := checkAuth(auth); err != nil {
		return nil, err
	}

	seal := make([]byte, 32)
	if _, err := rand.Read(seal); err != nil {
		return nil, err
	}

	tmpl, err := pinTemplate()
	if err != nil {
		return nil, err
	}

	var out *Lock
	err = t.withSRK(nil, func(s srk) (err error) {
		h, err := freeEpochHandle(s.conn)
		if err != nil {
			return err
		}

		pub, err := epochNVPublic(h)
		if err != nil {
			return err
		}

		_, err = tpm2.NVDefineSpace{
			AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
			PublicInfo: tpm2.New2B(pub),
		}.Execute(s.conn)
		if err != nil {
			return fmt.Errorf("define epoch counter: %w", err)
		}

		defer func() {
			if err != nil { // nothing refers to E yet
				if pub, rerr := (tpm2.NVReadPublic{NVIndex: h}).Execute(s.conn); rerr == nil {
					err = errors.Join(err, undefine(s.conn, h, pub.NVName))
				}
			}
		}()

		// The first increment: the TPM starts E above any counter it deleted.
		if err := incrementEpoch(s.conn, h); err != nil {
			return err
		}

		name, k, err := readEpoch(s.conn, h)
		if err != nil {
			return err
		}

		l := &Lock{SRKName: s.name.Buffer, Handle: uint32(h), EpochName: name.Buffer, Epoch: k}
		if l.Parent, err = s.newParent(l, k); err != nil {
			return err
		}

		p, err := s.load(l.Parent)
		if err != nil {
			return err
		}
		defer flush(s.conn, p.handle)
		// Salted and encrypted, so the PIN's value is not visible on the TPM bus.
		sess, done, err := epochSession(s.conn, l, k, tpm2.Salted(s.handle, s.pub), tpm2.AESEncryption(128, tpm2.EncryptIn))
		if err != nil {
			return err
		}
		defer done()
		rsp, err := tpm2.Create{
			ParentHandle: p.auth(sess),
			InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
				UserAuth: tpm2.TPM2BAuth{Buffer: auth},
				Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: seal}),
			}},
			InPublic: tpm2.New2B(tmpl),
		}.Execute(s.conn)
		if err != nil {
			return fmt.Errorf("create PIN object: %w", mapEpochError(err))
		}

		l.PIN = Wrapped{Private: rsp.OutPrivate.Buffer, Public: rsp.OutPublic.Bytes()}
		out = l

		return nil
	})

	return out, err
}

// CheckPIN proves the authorization value to the TPM.
func (t *TPM) CheckPIN(l *Lock, auth []byte) error {
	if err := checkAuth(auth); err != nil {
		return err
	}

	return t.withSRK(l.SRKName, func(s srk) error {
		return s.withPIN(l, func(a loaded) error {
			return s.withSession(auth, func(session tpm2.Session) error {
				_, err := tpm2.Unseal{ItemHandle: a.auth(session)}.Execute(s.conn)
				return mapError(err)
			}, tpm2.AESEncryption(128, tpm2.EncryptOut))
		})
	})
}

// Rotate changes the PIN and moves A and C to a new epoch, so that every older
// copy of the lock stops working. C also gets a value nobody keeps. newAuth may equal oldAuth. save must store the
// pending rotation durably: it is called before E is incremented, and after a
// crash Complete finishes it.
func (t *TPM) Rotate(l *Lock, oldAuth, newAuth []byte, save func(*Pending) error) (*Lock, error) {
	if err := errors.Join(checkAuth(oldAuth), checkAuth(newAuth)); err != nil {
		return nil, err
	}

	var out *Lock
	err := t.withSRK(l.SRKName, func(s srk) error {
		next, err := s.newParent(l, l.Epoch+1)
		if err != nil {
			return err
		}

		// Rounds, because swtpm and raw TPMs hold three loaded objects.
		// Round 1: SRK, P_k, A. Change A's PIN; this copy is never saved.
		p, err := s.load(l.Parent)
		if err != nil {
			return err
		}

		changed, err := s.changePIN(l, p, oldAuth, newAuth)
		if err != nil {
			flush(s.conn, p.handle)
			return err
		}

		a, err := loadInEpoch(s.conn, p, l, l.Epoch, Wrapped{Private: changed, Public: l.PIN.Public})
		flush(s.conn, p.handle)
		if err != nil {
			return err
		}

		pending, err := s.moveLock(l, a, next, newAuth)
		if err != nil {
			return err
		}

		if err := save(pending); err != nil {
			return fmt.Errorf("save pending rotation: %w", err)
		}

		if err := incrementEpoch(s.conn, tpm2.TPMHandle(l.Handle)); err != nil {
			return err
		}

		// Last round: SRK, P_{k+1}.
		nextParent, err := s.load(next)
		if err != nil {
			return err
		}
		defer flush(s.conn, nextParent.handle)
		out, err = s.finish(l, pending, nextParent)

		return err
	})

	return out, err
}

// moveLock moves A, and C if there is one, to the parent next. It flushes a.
func (s srk) moveLock(l *Lock, a loaded, next Wrapped, auth []byte) (*Pending, error) {
	pending := &Pending{Epoch: l.Epoch + 1, Parent: next}
	var change, move tpm2.Session
	// Round 2: SRK, A, P_{k+1}. Move A, and prove the PIN for C while A is loaded.
	err := func() error {
		defer flush(s.conn, a.handle)
		nextParent, err := s.load(next)
		if err != nil {
			return err
		}
		defer flush(s.conn, nextParent.handle)
		dup, err := s.moveTo(a, nextParent, auth)
		if err != nil {
			return err
		}

		pending.Duplicate, pending.Seed = dup.Duplicate.Buffer, dup.OutSymSeed.Buffer
		if l.Conv == nil {
			return nil
		}

		if change, _, err = s.convSession(l, a, auth, tpm2.TPMCCObjectChangeAuth); err != nil {
			return err
		}

		move, _, err = s.convSession(l, a, auth, tpm2.TPMCCDuplicate)

		return err
	}()
	for _, sess := range []tpm2.Session{change, move} {
		if sess != nil {
			defer flush(s.conn, sess.Handle())
		}
	}

	if err != nil || l.Conv == nil {
		return pending, err
	}

	// Round 3: SRK, C, and P_k or P_{k+1}.
	dup, err := s.moveConv(l, next, change, move)
	if err != nil {
		return nil, err
	}

	pending.ConvDuplicate, pending.ConvSeed = dup.Duplicate.Buffer, dup.OutSymSeed.Buffer

	return pending, nil
}

// changePIN changes A's PIN under P_k and returns the new private area.
func (s srk) changePIN(l *Lock, p loaded, oldAuth, newAuth []byte) ([]byte, error) {
	a, err := loadInEpoch(s.conn, p, l, l.Epoch, l.PIN)
	if err != nil {
		return nil, err
	}
	defer flush(s.conn, a.handle)
	// Encrypted, so the new value is not visible on the TPM bus.
	sess, done, err := s.pinSession(oldAuth, tpm2.TPMCCObjectChangeAuth, tpm2.AESEncryption(128, tpm2.EncryptIn))
	if err != nil {
		return nil, err
	}
	defer done()
	rsp, err := tpm2.ObjectChangeAuth{
		ObjectHandle: a.auth(sess),
		ParentHandle: p.named(),
		NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
	}.Execute(s.conn)
	if err != nil {
		return nil, fmt.Errorf("change PIN: %w", mapError(err))
	}

	return rsp.OutPrivate.Buffer, nil
}

// epochOf reads E's value, after checking that E is still the counter l was made with.
func epochOf(conn transport.TPM, l *Lock) (uint64, error) {
	name, k, err := readEpoch(conn, tpm2.TPMHandle(l.Handle))
	switch {
	case err != nil:
		return 0, err
	case !bytes.Equal(name.Buffer, l.EpochName):
		return 0, fmt.Errorf("%w: epoch counter defined again", ErrLockInvalid)
	}

	return k, nil
}

// CheckLock reports ErrLockInvalid if l can never be used again, without the
// PIN: E was deleted, defined again, or moved past l's epoch. It changes nothing.
func (t *TPM) CheckLock(l *Lock) error {
	return t.withSRK(l.SRKName, func(s srk) error {
		k, err := epochOf(s.conn, l)
		if err == nil && k != l.Epoch {
			err = fmt.Errorf("%w: epoch %d, lock %d", ErrLockInvalid, k, l.Epoch)
		}

		return err
	})
}

// Complete finishes a pending rotation of l. It returns nil if the rotation
// never reached the TPM, so l is still the lock.
func (t *TPM) Complete(l *Lock, pending *Pending) (*Lock, error) {
	var out *Lock
	err := t.withSRK(l.SRKName, func(s srk) error {
		k, err := epochOf(s.conn, l)
		switch {
		case err != nil:
			return err
		case k == l.Epoch:
			return nil
		case k != pending.Epoch:
			return fmt.Errorf("%w: epoch %d, lock %d", ErrLockInvalid, k, l.Epoch)
		}

		nextParent, err := s.load(pending.Parent)
		if err != nil {
			return err
		}
		defer flush(s.conn, nextParent.handle)
		out, err = s.finish(l, pending, nextParent)

		return err
	})

	return out, err
}

// DeleteLock deletes the lock's epoch counter, which makes the lock and every
// passkey bound to it useless. An index that is not the one the lock names is
// left alone; one that is gone already is no error.
func (t *TPM) DeleteLock(l *Lock) error {
	return t.withConn(func(conn transport.TPM) error {
		h := tpm2.TPMHandle(l.Handle)
		if h < EpochFirst || h > EpochLast {
			return fmt.Errorf("NV index %#x is not an epoch counter", h)
		}

		pub, err := tpm2.NVReadPublic{NVIndex: h}.Execute(conn)
		switch {
		case errors.Is(err, tpm2.TPMRCHandle):
			return nil
		case err != nil:
			return fmt.Errorf("read epoch counter: %w", err)
		case !bytes.Equal(pub.NVName.Buffer, l.EpochName):
			return nil // not ours
		}

		if err := undefine(conn, h, pub.NVName); err != nil {
			return fmt.Errorf("delete epoch counter: %w", err)
		}

		return nil
	})
}
