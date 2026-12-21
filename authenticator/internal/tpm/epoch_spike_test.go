package tpm

// Spike for the epoch design: sign-in methods that can change, no owner
// password, and root without the PIN able only to destroy passkeys, never to
// use them. Tests only; nothing in the package uses this yet.
//
//	E    NV counter (the epoch). Only goes up, even if deleted and defined again.
//	P_k  storage key, usable as a parent only while E == k (PolicyNV)
//	A    PIN object under P_k: auth = PIN, DA-protected, name fixed for life
//	C    convenience object under P_k: auth = random, known to the service only while on
//	key  PolicyOR(PolicySecret(A, site), PolicySecret(C, site))
//
// Changing the PIN or switching convenience off moves A and C to P_{k+1} and
// increments E: every older copy of A and C sits under a parent that can never
// be used again. Moving A or C, or changing C, needs the PIN.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"davidanastasov.com/signet/authenticator/internal/tpmtest"
)

const (
	epochHandle   tpm2.TPMHandle = 0x01A00001
	counterHandle tpm2.TPMHandle = 0x01A00002 // for the counter-only test
)

var (
	pin1   = bytes.Repeat([]byte("a"), AuthSize)
	pin2   = bytes.Repeat([]byte("c"), AuthSize)
	badPIN = bytes.Repeat([]byte("b"), AuthSize)
	siteA  = sha256.Sum256([]byte("a.example"))
	siteB  = sha256.Sum256([]byte("b.example"))
	msg    = sha256.Sum256([]byte("message"))
)

// blob is a wrapped object as the state file keeps it.
type blob struct {
	pub  tpm2.TPM2BPublic
	priv tpm2.TPM2BPrivate
}

// files is everything of a user outside the TPM: what root can copy and put back.
type files struct {
	epoch  uint64
	parent blob
	pin    tpm2.TPM2BPrivate // A, under parent
	conv   tpm2.TPM2BPrivate // C, under parent
}

// user is one user's setup: names fixed for life, and the current files.
type user struct {
	epochName tpm2.TPM2BName
	pinPub    tpm2.TPM2BPublic
	convPub   tpm2.TPM2BPublic
	pinName   tpm2.TPM2BName
	convName  tpm2.TPM2BName
	files
}

type obj struct {
	h    tpm2.TPMHandle
	name tpm2.TPM2BName
}

type lab struct {
	t    *testing.T
	sw   *tpmtest.SWTPM
	conn transport.TPMCloser
}

func newLab(t *testing.T) *lab {
	t.Helper()
	sw := tpmtest.Start(t)
	sw.SetMaxTries(t, 32) // swtpm allows 3; some tests spend wrong PINs on purpose
	l := &lab{t: t, sw: sw}
	l.connect()

	return l
}

func (l *lab) connect() {
	conn, err := openPath(l.sw.Path)
	if err != nil {
		l.t.Fatal(err)
	}

	l.conn = conn
	l.t.Cleanup(func() { _ = conn.Close() })
}

func (l *lab) reboot() {
	_ = l.conn.Close()
	l.sw.Reboot(l.t)
	l.connect()
}

// must(f())(t) fails the test if f returned an error.
func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}

		return v
	}
}

func randAuth() []byte {
	b := make([]byte, AuthSize)
	_, _ = rand.Read(b)
	for i := range b {
		b[i] |= 1 // go-tpm cuts auth values at a zero byte (see checkAuth)
	}

	return b
}

func be64(k uint64) []byte { return binary.BigEndian.AppendUint64(nil, k) }

// ---- policy digests (what objects are created with) ----

func digest(t *testing.T, cmds ...tpm2.PolicyCommand) []byte {
	t.Helper()
	calc := must(tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256))(t)
	for _, c := range cmds {
		if err := c.Update(calc); err != nil {
			t.Fatal(err)
		}
	}

	return calc.Hash().Digest
}

func orOf(branches [][]byte) tpm2.PolicyOr {
	list := make([]tpm2.TPM2BDigest, len(branches))
	for i, b := range branches {
		list[i] = tpm2.TPM2BDigest{Buffer: b}
	}

	return tpm2.PolicyOr{PHashList: tpm2.TPMLDigest{Digests: list}}
}

func secretOf(name tpm2.TPM2BName, ref []byte) tpm2.PolicySecret {
	return tpm2.PolicySecret{AuthHandle: tpm2.NamedHandle{Name: name}, PolicyRef: tpm2.TPM2BNonce{Buffer: ref}}
}

// A: duplicate or change its auth, both with the PIN itself.
func pinBranches(t *testing.T) [][]byte {
	return [][]byte{
		digest(t, tpm2.PolicyCommandCode{Code: tpm2.TPMCCDuplicate}, tpm2.PolicyAuthValue{}),
		digest(t, tpm2.PolicyCommandCode{Code: tpm2.TPMCCObjectChangeAuth}, tpm2.PolicyAuthValue{}),
	}
}

// C: duplicate or change its auth, both with A's PIN, never with C's own value.
func convBranches(t *testing.T, pinName tpm2.TPM2BName) [][]byte {
	return [][]byte{
		digest(t, tpm2.PolicyCommandCode{Code: tpm2.TPMCCDuplicate}, secretOf(pinName, nil)),
		digest(t, tpm2.PolicyCommandCode{Code: tpm2.TPMCCObjectChangeAuth}, secretOf(pinName, nil)),
	}
}

// E: increment with the PIN.
func epochPolicy(t *testing.T, pinName tpm2.TPM2BName) []byte {
	return digest(t, tpm2.PolicyCommandCode{Code: tpm2.TPMCCNVIncrement}, secretOf(pinName, nil))
}

func nvEq(name tpm2.TPM2BName, k uint64) tpm2.PolicyNV {
	return tpm2.PolicyNV{NVIndex: tpm2.NamedHandle{Handle: epochHandle, Name: name}, OperandB: tpm2.TPM2BOperand{Buffer: be64(k)}, Operation: tpm2.TPMEOEq}
}

// P_k: a parent only while E == k.
func parentPolicy(t *testing.T, epochName tpm2.TPM2BName, k uint64) []byte {
	return digest(t, nvEq(epochName, k))
}

// key: the PIN or the convenience object, for this site.
func keyBranches(t *testing.T, u *user, site [32]byte) [][]byte {
	return [][]byte{digest(t, secretOf(u.pinName, site[:])), digest(t, secretOf(u.convName, site[:]))}
}

// ---- templates ----

func secretTemplate(policy []byte, noDA bool) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgKeyedHash,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			// FixedTPM and FixedParent clear: it moves to a new parent every epoch.
			UserWithAuth:    true, // PolicySecret proves the auth value
			AdminWithPolicy: true, // changing the auth value only by policy
			NoDA:            noDA,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
	}
}

func parentTemplate(policy []byte) tpm2.TPMTPublic {
	p := tpm2.ECCSRKTemplate
	p.ObjectAttributes.UserWithAuth = false
	p.ObjectAttributes.AdminWithPolicy = true
	p.AuthPolicy = tpm2.TPM2BDigest{Buffer: policy}

	return p
}

func epochPublic(policy []byte) tpm2.TPMSNVPublic {
	return tpm2.TPMSNVPublic{
		NVIndex: epochHandle,
		NameAlg: tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{
			NT:          tpm2.TPMNTCounter,
			PolicyWrite: true, // increment only through the policy: the PIN
			AuthRead:    true, // empty auth value: anyone may read it
			NoDA:        true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		DataSize:   8,
	}
}

// ---- TPM plumbing ----

func (l *lab) flush(o obj) { flush(l.conn, o.h) }

func (l *lab) primary(hierarchy tpm2.TPMHandle) obj {
	rsp := must(tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: hierarchy, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(l.conn))(l.t)

	return obj{rsp.ObjectHandle, rsp.Name}
}

func (l *lab) create(parent obj, auth tpm2.Session, tmpl tpm2.TPMTPublic, userAuth, data []byte) (blob, error) {
	sens := &tpm2.TPMSSensitiveCreate{UserAuth: tpm2.TPM2BAuth{Buffer: userAuth}}
	if data != nil {
		sens.Data = tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: data})
	}

	rsp, err := tpm2.Create{
		ParentHandle: tpm2.AuthHandle{Handle: parent.h, Name: parent.name, Auth: auth},
		InSensitive:  tpm2.TPM2BSensitiveCreate{Sensitive: sens},
		InPublic:     tpm2.New2B(tmpl),
	}.Execute(l.conn)
	if err != nil {
		return blob{}, err
	}

	return blob{rsp.OutPublic, rsp.OutPrivate}, nil
}

func (l *lab) load(parent obj, auth tpm2.Session, b blob) (obj, error) {
	rsp, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: parent.h, Name: parent.name, Auth: auth},
		InPrivate:    b.priv,
		InPublic:     b.pub,
	}.Execute(l.conn)
	if err != nil {
		return obj{}, err
	}

	return obj{rsp.ObjectHandle, rsp.Name}, nil
}

type step func(tpm2.Session) error

// policy starts a policy session and runs steps on it. auth is the object's
// auth value, for branches with PolicyAuthValue.
func (l *lab) policy(auth []byte, steps ...step) (tpm2.Session, func(), error) {
	var opts []tpm2.AuthOption
	if auth != nil {
		opts = append(opts, tpm2.Auth(auth))
	}

	s, done, err := tpm2.PolicySession(l.conn, tpm2.TPMAlgSHA256, 16, opts...)
	if err != nil {
		return nil, nil, err
	}

	for _, st := range steps {
		if err := st(s); err != nil {
			_ = done()
			return nil, nil, err
		}
	}

	return s, func() { _ = done() }, nil
}

func (l *lab) cc(code tpm2.TPMCC) step {
	return func(s tpm2.Session) error {
		_, err := tpm2.PolicyCommandCode{PolicySession: s.Handle(), Code: code}.Execute(l.conn)
		return err
	}
}

func (l *lab) authValue() step {
	return func(s tpm2.Session) error {
		_, err := tpm2.PolicyAuthValue{PolicySession: s.Handle()}.Execute(l.conn)
		return err
	}
}

func (l *lab) secret(o obj, auth, ref []byte) step {
	return func(s tpm2.Session) error {
		hs, done, err := tpm2.HMACSession(l.conn, tpm2.TPMAlgSHA256, 16, tpm2.Auth(auth))
		if err != nil {
			return err
		}

		defer func() { _ = done() }()
		_, err = tpm2.PolicySecret{
			AuthHandle:    tpm2.AuthHandle{Handle: o.h, Name: o.name, Auth: hs},
			PolicySession: s.Handle(),
			NonceTPM:      s.NonceTPM(),
			PolicyRef:     tpm2.TPM2BNonce{Buffer: ref},
		}.Execute(l.conn)

		return err
	}
}

func (l *lab) or(branches [][]byte) step {
	return func(s tpm2.Session) error {
		cmd := orOf(branches)
		cmd.PolicySession = s.Handle()
		_, err := cmd.Execute(l.conn)

		return err
	}
}

func (l *lab) nv(epochName tpm2.TPM2BName, k uint64) step {
	return func(s tpm2.Session) error {
		cmd := nvEq(epochName, k)
		cmd.AuthHandle = tpm2.AuthHandle{Handle: epochHandle, Name: epochName, Auth: tpm2.PasswordAuth(nil)}
		cmd.PolicySession = s.Handle()
		_, err := cmd.Execute(l.conn)

		return err
	}
}

// inEpoch loads a child of P_k, proving E == k.
func (l *lab) inEpoch(parent obj, u *user, k uint64, b blob) (obj, error) {
	s, done, err := l.policy(nil, l.nv(u.epochName, k))
	if err != nil {
		return obj{}, err
	}
	defer done()

	return l.load(parent, s, b)
}

// parent loads P_k from the files; only it stays loaded.
func (l *lab) parent(f files) (obj, error) {
	srk := l.primary(tpm2.TPMRHOwner)
	defer l.flush(srk)

	return l.load(srk, tpm2.PasswordAuth(nil), f.parent)
}

func (l *lab) duplicate(o, newParent obj, s tpm2.Session) (*tpm2.DuplicateResponse, error) {
	return tpm2.Duplicate{
		ObjectHandle:    tpm2.AuthHandle{Handle: o.h, Name: o.name, Auth: s},
		NewParentHandle: tpm2.NamedHandle{Handle: newParent.h, Name: newParent.name},
		Symmetric:       tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
	}.Execute(l.conn)
}

func (l *lab) importInEpoch(parent obj, u *user, k uint64, pub tpm2.TPM2BPublic, d *tpm2.DuplicateResponse) (tpm2.TPM2BPrivate, error) {
	s, done, err := l.policy(nil, l.nv(u.epochName, k))
	if err != nil {
		return tpm2.TPM2BPrivate{}, err
	}
	defer done()
	rsp, err := tpm2.Import{
		ParentHandle: tpm2.AuthHandle{Handle: parent.h, Name: parent.name, Auth: s},
		ObjectPublic: pub,
		Duplicate:    d.Duplicate,
		InSymSeed:    d.OutSymSeed,
		Symmetric:    tpm2.TPMTSymDef{Algorithm: tpm2.TPMAlgNull},
	}.Execute(l.conn)
	if err != nil {
		return tpm2.TPM2BPrivate{}, err
	}

	return rsp.OutPrivate, nil
}

func (l *lab) readNV(h tpm2.TPMHandle) (tpm2.TPM2BName, uint64, error) {
	pub, err := tpm2.NVReadPublic{NVIndex: h}.Execute(l.conn)
	if err != nil {
		return tpm2.TPM2BName{}, 0, err
	}

	rsp, err := tpm2.NVRead{
		AuthHandle: tpm2.AuthHandle{Handle: h, Name: pub.NVName, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: h, Name: pub.NVName},
		Size:       8,
	}.Execute(l.conn)
	if err != nil {
		return pub.NVName, 0, err
	}

	return pub.NVName, binary.BigEndian.Uint64(rsp.Data.Buffer), nil
}

func (l *lab) nvName(h tpm2.TPMHandle) tpm2.TPM2BName {
	return must(tpm2.NVReadPublic{NVIndex: h}.Execute(l.conn))(l.t).NVName
}

func (l *lab) define(pub tpm2.TPMSNVPublic) error {
	_, err := tpm2.NVDefineSpace{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		PublicInfo: tpm2.New2B(pub),
	}.Execute(l.conn)

	return err
}

func (l *lab) undefine(h tpm2.TPMHandle) error {
	_, err := tpm2.NVUndefineSpace{
		AuthHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		NVIndex:    tpm2.NamedHandle{Handle: h, Name: l.nvName(h)},
	}.Execute(l.conn)

	return err
}

func (l *lab) increment(h tpm2.TPMHandle, auth tpm2.Session) error {
	name := l.nvName(h)
	_, err := tpm2.NVIncrement{
		AuthHandle: tpm2.AuthHandle{Handle: h, Name: name, Auth: auth},
		NVIndex:    tpm2.NamedHandle{Handle: h, Name: name},
	}.Execute(l.conn)

	return err
}

func (l *lab) failures() uint32 {
	rsp := must(tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTLockoutCounter),
		PropertyCount: 1,
	}.Execute(l.conn))(l.t)

	return must(rsp.CapabilityData.Data.TPMProperties())(l.t).TPMProperty[0].Value
}

// ---- the design's operations ----

// setup makes A, E, P_k0 and C for a new user. A is created under a primary in
// the null hierarchy, which the TPM forgets at the next reboot, and only lives
// in memory there; it is moved to P_k0 before anything is saved.
func (l *lab) setup(pin []byte) *user {
	t := l.t
	u := &user{}
	null := l.primary(tpm2.TPMRHNull)
	tmp := must(l.create(null, tpm2.PasswordAuth(nil), secretTemplate(digest(t, orOf(pinBranches(t))), false), pin, randAuth()))(t)
	u.pinPub = tmp.pub
	a := must(l.load(null, tpm2.PasswordAuth(nil), tmp))(t)
	l.flush(null)
	defer l.flush(a)
	u.pinName = a.name

	// E, and its first increment: the TPM starts it above any counter it ever had.
	if err := l.define(epochPublic(epochPolicy(t, a.name))); err != nil {
		t.Fatal(err)
	}

	s, done := must2(l.policy(nil, l.cc(tpm2.TPMCCNVIncrement), l.secret(a, pin, nil)))(t)
	if err := l.increment(epochHandle, s); err != nil {
		t.Fatal(err)
	}

	done()
	var err error
	u.epochName, u.epoch, err = l.readNV(epochHandle)
	if err != nil {
		t.Fatal(err)
	}

	// P_k0, then A moved into it.
	srk := l.primary(tpm2.TPMRHOwner)
	u.parent = must(l.create(srk, tpm2.PasswordAuth(nil), parentTemplate(parentPolicy(t, u.epochName, u.epoch)), nil, nil))(t)
	p := must(l.load(srk, tpm2.PasswordAuth(nil), u.parent))(t)
	l.flush(srk)
	defer l.flush(p)
	s, done = must2(l.policy(pin, l.cc(tpm2.TPMCCDuplicate), l.authValue(), l.or(pinBranches(t))))(t)
	dup := must(l.duplicate(a, p, s))(t)
	done()
	u.pin = must(l.importInEpoch(p, u, u.epoch, u.pinPub, dup))(t)

	// C straight under P_k0, with an auth value nobody keeps: convenience off.
	s, done = must2(l.policy(nil, l.nv(u.epochName, u.epoch)))(t)
	c := must(l.create(p, s, secretTemplate(digest(t, orOf(convBranches(t, a.name))), true), randAuth(), randAuth()))(t)
	done()
	u.convPub, u.conv = c.pub, c.priv
	cpub := must(c.pub.Contents())(t)
	u.convName = *must(tpm2.ObjectName(cpub))(t)

	return u
}

func must2[A, B any](a A, b B, err error) func(*testing.T) (A, B) {
	return func(t *testing.T) (A, B) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}

		return a, b
	}
}

// newKey makes a passkey for site under the SRK, as today.
func (l *lab) newKey(u *user, site [32]byte) (blob, *ecdsa.PublicKey) {
	t := l.t
	srk := l.primary(tpm2.TPMRHOwner)
	defer l.flush(srk)
	k := must(l.create(srk, tpm2.PasswordAuth(nil), keyTemplate(digest(t, orOf(keyBranches(t, u, site)))), nil, nil))(t)

	return k, must(ecdsaPublic(must(k.pub.Contents())(t)))(t)
}

// sign signs msg with key, through the PIN object (auth = PIN) or the
// convenience object (auth = its secret), using the given files.
func (l *lab) sign(u *user, f files, viaConv bool, auth []byte, key blob, site [32]byte) ([]byte, error) {
	what, b := "PIN object", blob{u.pinPub, f.pin}
	if viaConv {
		what, b = "convenience object", blob{u.convPub, f.conv}
	}

	p, err := l.parent(f)
	if err != nil {
		return nil, fmt.Errorf("load parent: %w", err)
	}

	x, err := l.inEpoch(p, u, f.epoch, b)
	l.flush(p)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", what, err)
	}
	defer l.flush(x)

	return l.signWith(u, x, what, auth, key, site)
}

// signWith signs through an object that is already loaded.
func (l *lab) signWith(u *user, x obj, what string, auth []byte, key blob, site [32]byte) ([]byte, error) {
	srk := l.primary(tpm2.TPMRHOwner)
	defer l.flush(srk)
	k, err := l.load(srk, tpm2.PasswordAuth(nil), key)
	if err != nil {
		return nil, fmt.Errorf("load key: %w", err)
	}
	defer l.flush(k)
	s, done, err := l.policy(nil, l.secret(x, auth, site[:]), l.or(keyBranches(l.t, u, site)))
	if err != nil {
		return nil, fmt.Errorf("prove %s: %w", what, err)
	}
	defer done()
	rsp, err := tpm2.Sign{
		KeyHandle:  tpm2.AuthHandle{Handle: k.h, Name: k.name, Auth: s},
		Digest:     tpm2.TPM2BDigest{Buffer: msg[:]},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(l.conn)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}

	sig, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, err
	}

	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer),
	})
}

// rotate changes the PIN (newPIN may equal oldPIN), moves A and C to P_{k+1}
// and increments E. Only at the end does it replace u.files. swtpm holds three
// loaded objects, so it loads in rounds and proves the policies for C and E
// while A is loaded.
func (l *lab) rotate(u *user, oldPIN, newPIN []byte) error {
	t, f, k1 := l.t, u.files, u.epoch+1
	srk := l.primary(tpm2.TPMRHOwner)
	next, err := l.create(srk, tpm2.PasswordAuth(nil), parentTemplate(parentPolicy(t, u.epochName, k1)), nil, nil)
	if err != nil {
		l.flush(srk)
		return err
	}

	p, err := l.load(srk, tpm2.PasswordAuth(nil), f.parent)
	if err != nil {
		l.flush(srk)
		return err
	}

	np, err := l.load(srk, tpm2.PasswordAuth(nil), next)
	l.flush(srk)
	if err != nil {
		l.flush(p)
		return err
	}
	defer l.flush(np)

	// Round 1: change A's PIN, prove the PIN for C's move and E's increment, move A.
	a, err := l.inEpoch(p, u, f.epoch, blob{u.pinPub, f.pin})
	if err != nil {
		l.flush(p)
		return fmt.Errorf("load PIN object: %w", err)
	}

	s, done, err := l.policy(oldPIN, l.cc(tpm2.TPMCCObjectChangeAuth), l.authValue(), l.or(pinBranches(t)))
	if err != nil {
		l.flush(a)
		l.flush(p)

		return fmt.Errorf("change PIN: %w", err)
	}

	ch, err := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: a.h, Name: a.name, Auth: s},
		ParentHandle: tpm2.NamedHandle{Handle: p.h, Name: p.name},
		NewAuth:      tpm2.TPM2BAuth{Buffer: newPIN},
	}.Execute(l.conn)
	done()
	l.flush(a)
	if err != nil {
		l.flush(p)
		return fmt.Errorf("change PIN: %w", err)
	}

	newPin := ch.OutPrivate
	a, err = l.inEpoch(p, u, f.epoch, blob{u.pinPub, newPin})
	l.flush(p)
	if err != nil {
		return err
	}

	sConv, doneConv, err := l.policy(nil, l.cc(tpm2.TPMCCDuplicate), l.secret(a, newPIN, nil), l.or(convBranches(t, u.pinName)))
	if err != nil {
		l.flush(a)
		return err
	}
	defer doneConv()
	sInc, doneInc, err := l.policy(nil, l.cc(tpm2.TPMCCNVIncrement), l.secret(a, newPIN, nil))
	if err != nil {
		l.flush(a)
		return err
	}
	defer doneInc()
	s, done, err = l.policy(newPIN, l.cc(tpm2.TPMCCDuplicate), l.authValue(), l.or(pinBranches(t)))
	if err != nil {
		l.flush(a)
		return err
	}

	dupA, err := l.duplicate(a, np, s)
	done()
	l.flush(a)
	if err != nil {
		return fmt.Errorf("move PIN object: %w", err)
	}

	// Round 2: move C with the proof from round 1.
	if p, err = l.parent(f); err != nil {
		return err
	}

	c, err := l.inEpoch(p, u, f.epoch, blob{u.convPub, f.conv})
	l.flush(p)
	if err != nil {
		return err
	}

	dupC, err := l.duplicate(c, np, sConv)
	l.flush(c)
	if err != nil {
		return fmt.Errorf("move convenience object: %w", err)
	}

	// A real service saves dupA and dupC here, then increments: a crash after
	// the increment finishes the imports on the next start.
	if err := l.increment(epochHandle, sInc); err != nil {
		return fmt.Errorf("increment epoch: %w", err)
	}

	pinPriv, err := l.importInEpoch(np, u, k1, u.pinPub, dupA)
	if err != nil {
		return err
	}

	convPriv, err := l.importInEpoch(np, u, k1, u.convPub, dupC)
	if err != nil {
		return err
	}

	u.files = files{epoch: k1, parent: next, pin: pinPriv, conv: convPriv}

	return nil
}

// setConv changes C's auth value, which needs the PIN.
func (l *lab) setConv(u *user, pin, value []byte) error {
	p, err := l.parent(u.files)
	if err != nil {
		return err
	}
	defer l.flush(p)
	a, err := l.inEpoch(p, u, u.epoch, blob{u.pinPub, u.pin})
	if err != nil {
		return err
	}
	defer l.flush(a)
	c, err := l.inEpoch(p, u, u.epoch, blob{u.convPub, u.conv})
	if err != nil {
		return err
	}
	defer l.flush(c)
	s, done, err := l.policy(nil, l.cc(tpm2.TPMCCObjectChangeAuth), l.secret(a, pin, nil), l.or(convBranches(l.t, u.pinName)))
	if err != nil {
		return fmt.Errorf("prove PIN: %w", err)
	}
	defer done()
	rsp, err := tpm2.ObjectChangeAuth{
		ObjectHandle: tpm2.AuthHandle{Handle: c.h, Name: c.name, Auth: s},
		ParentHandle: tpm2.NamedHandle{Handle: p.h, Name: p.name},
		NewAuth:      tpm2.TPM2BAuth{Buffer: value},
	}.Execute(l.conn)
	if err != nil {
		return err
	}

	u.conv = rsp.OutPrivate

	return nil
}

func (l *lab) convenienceOn(u *user, pin []byte) ([]byte, error) {
	v := randAuth()
	return v, l.setConv(u, pin, v)
}

// convenienceOff gives C a value nobody keeps, then rotates the epoch so that
// copies of C with the old value die with their parent.
func (l *lab) convenienceOff(u *user, pin []byte) error {
	if err := l.setConv(u, pin, randAuth()); err != nil {
		return err
	}

	return l.rotate(u, pin, pin)
}

// ---- assertions ----

func verifies(t *testing.T, pub *ecdsa.PublicKey, sig []byte, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}

	if !ecdsa.VerifyASN1(pub, msg[:], sig) {
		t.Fatal("signature does not verify")
	}
}

func refused(t *testing.T, what string, err error, want ...tpm2.TPMRC) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: the TPM allowed it", what)
	}

	for _, rc := range want {
		if errors.Is(err, rc) {
			t.Logf("%s: refused: %v", what, err)
			return
		}
	}

	if len(want) > 0 {
		t.Fatalf("%s: refused, but not with %v: %v", what, want, err)
	}

	t.Logf("%s: refused: %v", what, err)
}

// ---- the proofs ----

// The property everything rests on: a counter deleted and defined again, even
// after a reboot, comes back higher than it ever was.
func TestEpochCounterNeverGoesBack(t *testing.T) {
	l := newLab(t)
	pub := tpm2.TPMSNVPublic{
		NVIndex:    counterHandle,
		NameAlg:    tpm2.TPMAlgSHA256,
		Attributes: tpm2.TPMANV{NT: tpm2.TPMNTCounter, AuthWrite: true, AuthRead: true, NoDA: true},
		DataSize:   8,
	}
	if err := l.define(pub); err != nil {
		t.Fatal(err)
	}

	for range 5 {
		if err := l.increment(counterHandle, tpm2.PasswordAuth(nil)); err != nil {
			t.Fatal(err)
		}
	}

	_, before := must2(l.readNV(counterHandle))(t)
	if err := l.undefine(counterHandle); err != nil {
		t.Fatal(err)
	}

	l.reboot()
	if err := l.define(pub); err != nil {
		t.Fatal(err)
	}

	if _, _, err := l.readNV(counterHandle); err == nil {
		t.Fatal("a new counter can be read before its first increment")
	}

	if err := l.increment(counterHandle, tpm2.PasswordAuth(nil)); err != nil {
		t.Fatal(err)
	}

	_, after := must2(l.readNV(counterHandle))(t)
	t.Logf("before delete: %d, after define again and one increment: %d", before, after)
	if after <= before {
		t.Fatalf("counter went back: %d after %d", after, before)
	}
}

func TestEpochSignWithPIN(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, pub := l.newKey(u, siteA)
	for range 3 {
		sig, err := l.sign(u, u.files, false, pin1, key, siteA)
		verifies(t, pub, sig, err)
	}

	l.reboot()
	sig, err := l.sign(u, u.files, false, pin1, key, siteA)
	verifies(t, pub, sig, err)

	before := l.failures()
	_, err = l.sign(u, u.files, false, badPIN, key, siteA)
	refused(t, "wrong PIN", err, tpm2.TPMRCAuthFail)
	if l.failures() != before+1 {
		t.Fatalf("wrong PIN not counted: %d failures, was %d", l.failures(), before)
	}
}

// The site binding stays in the key: the service cannot use a key for another site.
func TestEpochSiteBinding(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, _ := l.newKey(u, siteA)
	_, err := l.sign(u, u.files, false, pin1, key, siteB)
	refused(t, "key of a.example, session for b.example", err, tpm2.TPMRCPolicyFail)
}

// The rollback of plan 1: an old copy of the files and the old PIN, after a PIN change.
func TestEpochRollbackRefused(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, pub := l.newKey(u, siteA)
	old := u.files
	if err := l.rotate(u, pin1, pin2); err != nil {
		t.Fatal(err)
	}

	t.Logf("epoch %d -> %d", old.epoch, u.epoch)
	sig, err := l.sign(u, u.files, false, pin2, key, siteA)
	verifies(t, pub, sig, err) // same key, new PIN

	_, err = l.sign(u, u.files, false, pin1, key, siteA)
	refused(t, "old PIN, current files", err, tpm2.TPMRCAuthFail)
	_, err = l.sign(u, old, false, pin1, key, siteA)
	refused(t, "old PIN, old files put back", err, tpm2.TPMRCPolicy)
	_, err = l.sign(u, old, false, pin2, key, siteA)
	refused(t, "new PIN, old files put back", err, tpm2.TPMRCPolicy)
}

func TestEpochConvenience(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, pub := l.newKey(u, siteA)

	// Off: nobody has C's value. Guesses are hopeless (256 bits) and do not
	// count towards the lockout, so C cannot be used to lock the PIN out either.
	before := l.failures()
	for range 5 {
		_, err := l.sign(u, u.files, true, randAuth(), key, siteA)
		refused(t, "guess at the convenience object", err, tpm2.TPMRCBadAuth)
	}

	if l.failures() != before {
		t.Fatalf("guesses at C were counted: %d, was %d", l.failures(), before)
	}

	// On: only with the PIN.
	_, err := l.convenienceOn(u, badPIN)
	refused(t, "switch convenience on with a wrong PIN", err, tpm2.TPMRCAuthFail)
	secret := must(l.convenienceOn(u, pin1))(t)
	sig, err := l.sign(u, u.files, true, secret, key, siteA)
	verifies(t, pub, sig, err) // no PIN
	whileOn := u.files

	// Off again: the old value is dead, also in a copy of the files from while it was on.
	if err := l.convenienceOff(u, pin1); err != nil {
		t.Fatal(err)
	}

	_, err = l.sign(u, u.files, true, secret, key, siteA)
	refused(t, "old convenience value, current files", err, tpm2.TPMRCBadAuth)
	_, err = l.sign(u, whileOn, true, secret, key, siteA)
	refused(t, "old convenience value, files from while it was on", err, tpm2.TPMRCPolicy)
	sig, err = l.sign(u, u.files, false, pin1, key, siteA)
	verifies(t, pub, sig, err)
}

// Root, owner password empty, no PIN: every change the design allows needs the
// PIN; each attempt is refused and counted.
func TestEpochNothingWithoutPIN(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, pub := l.newKey(u, siteA)

	counted := func(what string, err error) {
		t.Helper()
		refused(t, what, err, tpm2.TPMRCAuthFail)
	}
	before := l.failures()
	counted("change the PIN", l.rotate(u, badPIN, pin2))
	_, err := l.convenienceOn(u, badPIN)
	counted("switch convenience on", err)

	p := must(l.parent(u.files))(t)
	a := must(l.inEpoch(p, u, u.epoch, blob{u.pinPub, u.pin}))(t)
	l.flush(p)
	// a parent of root's own, with no policy
	srk := l.primary(tpm2.TPMRHOwner)
	own := must(l.load(srk, tpm2.PasswordAuth(nil), must(l.create(srk, tpm2.PasswordAuth(nil), tpm2.ECCSRKTemplate, nil, nil))(t)))(t)
	l.flush(srk)
	s, done, err := l.policy(badPIN, l.cc(tpm2.TPMCCDuplicate), l.authValue(), l.or(pinBranches(t)))
	if err != nil {
		t.Fatal(err)
	}

	_, err = l.duplicate(a, own, s)
	done()
	counted("move the PIN object to root's own parent", err)
	_, _, err = l.policy(nil, l.cc(tpm2.TPMCCNVIncrement), l.secret(a, badPIN, nil))
	counted("increment the epoch", err)
	l.flush(a)
	l.flush(own)

	if got := l.failures(); got != before+4 {
		t.Fatalf("%d failures counted, want 4", got-before)
	}

	sig, err := l.sign(u, u.files, false, pin1, key, siteA)
	verifies(t, pub, sig, err) // the failed attempts changed nothing
}

// Root, owner password empty: the one thing it can do without the PIN is
// delete E and define it again. That destroys the passkeys; it never opens them.
func TestEpochRecreateOnlyDestroys(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, _ := l.newKey(u, siteA)
	k := u.epoch

	// Defined again exactly as it was: same name once written, but nobody can
	// write it, since incrementing needs A, and A needs E == k to load.
	if err := l.undefine(epochHandle); err != nil {
		t.Fatal(err)
	}

	if err := l.define(epochPublic(epochPolicy(t, u.pinName))); err != nil {
		t.Fatal(err)
	}

	_, err := l.sign(u, u.files, false, pin1, key, siteA)
	refused(t, "sign after E is defined again", err)

	// Defined again with rules of root's own: root can increment it, but the
	// name differs and the value starts above k, so no parent accepts it.
	if err := l.undefine(epochHandle); err != nil {
		t.Fatal(err)
	}

	mine := epochPublic(nil)
	mine.Attributes.PolicyWrite, mine.Attributes.AuthWrite = false, true
	if err := l.define(mine); err != nil {
		t.Fatal(err)
	}

	if err := l.increment(epochHandle, tpm2.PasswordAuth(nil)); err != nil {
		t.Fatal(err)
	}

	_, v := must2(l.readNV(epochHandle))(t)
	t.Logf("epoch was %d; root's own counter starts at %d", k, v)
	if v <= k {
		t.Fatalf("root's counter reached the old epoch: %d <= %d", v, k)
	}

	_, err = l.sign(u, u.files, false, pin1, key, siteA)
	refused(t, "sign with root's own counter", err)
}

// The limit of the design: the epoch is checked when an object is loaded, not
// when it is used. Root that loads A before a PIN change and keeps it in the
// TPM (here with ContextSave) can still use the old PIN until the next reboot.
// The same holds for C after convenience is switched off. Root present at the
// change could capture the new PIN anyway; copies taken from disk are refused.
func TestEpochLiveRootKeepsOldObjectUntilReboot(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, pub := l.newKey(u, siteA)

	p := must(l.parent(u.files))(t)
	a := must(l.inEpoch(p, u, u.epoch, blob{u.pinPub, u.pin}))(t)
	l.flush(p)
	saved := must(tpm2.ContextSave{SaveHandle: a.h}.Execute(l.conn))(t).Context
	l.flush(a)

	if err := l.rotate(u, pin1, pin2); err != nil {
		t.Fatal(err)
	}

	back := func() (obj, error) {
		rsp, err := tpm2.ContextLoad{Context: saved}.Execute(l.conn)
		if err != nil {
			return obj{}, err
		}

		return obj{rsp.LoadedHandle, a.name}, nil
	}
	old := must(back())(t)
	sig, err := l.signWith(u, old, "kept PIN object", pin1, key, siteA)
	l.flush(old)
	verifies(t, pub, sig, err)
	t.Log("old PIN object kept loaded across the PIN change: still signs with the old PIN")

	l.reboot()
	_, err = back()
	refused(t, "kept PIN object after a reboot", err)
}

// Root wipes a user's lock and sets up a new one with a PIN of its own, then
// brings the old passkeys back. Each key's policy names the A and C it was
// made with, which nobody can make again: a passkey works only with its own
// lock, so a backup of the passkeys alone opens nothing.
func TestEpochNewLockDoesNotOpenOldPasskeys(t *testing.T) {
	l := newLab(t)
	u := l.setup(pin1)
	key, _ := l.newKey(u, siteA)

	if err := l.undefine(epochHandle); err != nil {
		t.Fatal(err)
	}

	root := l.setup(badPIN)
	_, err := l.sign(root, root.files, false, badPIN, key, siteA)
	refused(t, "old passkey, root's new lock, proof for the new A", err, tpm2.TPMRCPolicyFail)

	// The same, presenting the old A and C names to PolicyOR: the proof is for
	// root's A, which is not among them.
	mix := *root
	mix.pinName, mix.convName = u.pinName, u.convName
	_, err = l.sign(&mix, root.files, false, badPIN, key, siteA)
	refused(t, "old passkey, root's new lock, old names", err)
}

// Root can read the salt and iterations, so it can derive the auth value of
// any PIN it likes, and it might even guess the sealed data. A's name still
// cannot be made again: the TPM mixes in a seed of its own, kept only inside
// the encrypted blob. Same template, same PIN, same data: two names.
func TestEpochPINObjectNameCannotBeRepeated(t *testing.T) {
	l := newLab(t)
	srk := l.primary(tpm2.TPMRHOwner)
	defer l.flush(srk)
	tmpl := secretTemplate(digest(t, orOf(pinBranches(t))), false)
	data := bytes.Repeat([]byte("d"), 32)
	names := map[string]bool{}
	for range 2 {
		b := must(l.create(srk, tpm2.PasswordAuth(nil), tmpl, pin1, data))(t)
		names[string(must(tpm2.ObjectName(must(b.pub.Contents())(t)))(t).Buffer)] = true
	}

	if len(names) != 2 {
		t.Fatal("the same inputs made the same name twice")
	}
}
