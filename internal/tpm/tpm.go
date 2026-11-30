package tpm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

var (
	// ErrWrongPIN means the TPM rejected the PIN and counted the attempt.
	ErrWrongPIN = errors.New("wrong PIN")
	// ErrLockout means the TPM refuses PIN attempts until its lockout timer runs down.
	ErrLockout = errors.New("TPM is in dictionary-attack lockout")
	// ErrInvalidBlob means a wrapped object is malformed, was tampered with, or
	// was created by a different TPM.
	ErrInvalidBlob = errors.New("wrapped object is invalid for this TPM")
	// ErrPolicy means the TPM refused because the key's policy is not satisfied,
	// for example because the key belongs to a different relying party.
	ErrPolicy = errors.New("key policy not satisfied")
	// ErrDifferentTPM means the TPM is not the one the PIN was set up on.
	ErrDifferentTPM = errors.New("this TPM is not the one the PIN was set up on")
)

// AuthSize is the length of every authorization value given to this package.
const AuthSize = 32

// Wrapped is a TPM object encrypted by its parent. It is only usable on the TPM
// that created it, and the TPM detects any modification of it.
type Wrapped struct {
	Private []byte `json:"private"`
	Public  []byte `json:"public"`
}

// PINObject is the TPM object whose authorization value is derived from the PIN.
type PINObject struct {
	Wrapped
	// SRKName pins the storage key seen when the PIN was set. A TPM that shows
	// us a different one is a different TPM, or something in between.
	SRKName []byte `json:"srkName"`
}

// Lockout reports the TPM-wide dictionary-attack state.
type Lockout struct {
	Failed   uint32 // failures counted so far
	Max      uint32 // failures that trigger lockout
	Interval uint32 // seconds until one failure is forgiven
}

// Remaining is the number of PIN attempts left before lockout.
func (l Lockout) Remaining() uint32 {
	if l.Failed >= l.Max {
		return 0
	}
	return l.Max - l.Failed
}

// TPM is a handle to a TPM. It opens a connection per operation, so it keeps no
// state in the TPM between operations. It is safe for concurrent use.
type TPM struct {
	mu   sync.Mutex
	path string
	open func() (transport.TPMCloser, error)
}

// New returns a TPM for a path specification (see openPath). An empty path
// means the machine's only TPM; New fails if there is none or more than one.
func New(path string) (*TPM, error) {
	path, err := resolvePath(path)
	if err != nil {
		return nil, err
	}
	t := &TPM{path: path, open: func() (transport.TPMCloser, error) { return openPath(path) }}
	conn, err := t.open()
	if err != nil {
		return nil, err
	}
	return t, conn.Close()
}

// Path is the path specification of the TPM in use.
func (t *TPM) Path() string { return t.path }

// srk is the loaded primary storage key every other object hangs off.
type srk struct {
	conn   transport.TPM
	handle tpm2.TPMHandle
	name   tpm2.TPM2BName
	pub    tpm2.TPMTPublic
}

// withSession runs fn with an HMAC session that proves auth. Salting it with the
// SRK means neither the authorization value nor encrypted parameters are visible
// on the TPM bus. The session is always flushed: go-tpm's one-shot sessions stay
// open in the TPM when the command they authorize fails.
func (s srk) withSession(auth []byte, fn func(tpm2.Session) error, opts ...tpm2.AuthOption) error {
	opts = append(opts, tpm2.Auth(auth), tpm2.Salted(s.handle, s.pub))
	session, done, err := tpm2.HMACSession(s.conn, tpm2.TPMAlgSHA256, 16, opts...)
	if err != nil {
		return fmt.Errorf("start session: %w", err)
	}
	defer func() { _ = done() }()
	return fn(session)
}

// withObject runs fn with a wrapped object loaded under the SRK.
func (s srk) withObject(w Wrapped, fn func(tpm2.TPMHandle, tpm2.TPM2BName) error) error {
	rsp, err := tpm2.Load{
		ParentHandle: tpm2.AuthHandle{Handle: s.handle, Name: s.name, Auth: tpm2.PasswordAuth(nil)},
		InPrivate:    tpm2.TPM2BPrivate{Buffer: w.Private},
		InPublic:     tpm2.BytesAs2B[tpm2.TPMTPublic](w.Public),
	}.Execute(s.conn)
	if err != nil {
		return fmt.Errorf("load: %w", mapLoadError(err))
	}
	defer flush(s.conn, rsp.ObjectHandle)
	return fn(rsp.ObjectHandle, rsp.Name)
}

// withSRK opens the TPM, derives the SRK, runs fn, and flushes the SRK. If
// wantName is set, the SRK must have that name.
func (t *TPM) withSRK(wantName []byte, fn func(srk) error) (err error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	conn, err := t.open()
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, conn.Close()) }()

	// The template is fixed, so the TPM derives the same key every time from
	// its owner seed. Nothing is persisted.
	rsp, err := tpm2.CreatePrimary{
		PrimaryHandle: tpm2.AuthHandle{Handle: tpm2.TPMRHOwner, Auth: tpm2.PasswordAuth(nil)},
		InPublic:      tpm2.New2B(tpm2.ECCSRKTemplate),
	}.Execute(conn)
	if err != nil {
		return fmt.Errorf("create storage key: %w", mapError(err))
	}
	defer flush(conn, rsp.ObjectHandle)

	if wantName != nil && !bytes.Equal(wantName, rsp.Name.Buffer) {
		return ErrDifferentTPM
	}
	pub, err := rsp.OutPublic.Contents()
	if err != nil {
		return fmt.Errorf("parse storage key: %w", err)
	}
	// The salt is encrypted to this public key, so check that it really is the
	// key the (pinned) name describes.
	name, err := tpm2.ObjectName(pub)
	if err != nil || !bytes.Equal(name.Buffer, rsp.Name.Buffer) {
		return errors.New("storage key name does not match its public area")
	}
	return fn(srk{conn, rsp.ObjectHandle, rsp.Name, *pub})
}

// NewPIN creates a PIN object with the given authorization value.
//
// The object has the DA (dictionary attack) protection on, which is what makes
// the TPM count wrong PINs. The sealed data is random and never used: the object
// exists only as something whose authorization can be proven.
func (t *TPM) NewPIN(auth []byte) (*PINObject, error) {
	if err := checkAuth(auth); err != nil {
		return nil, err
	}
	seal := make([]byte, 32)
	if _, err := rand.Read(seal); err != nil {
		return nil, err
	}
	var out *PINObject
	err := t.withSRK(nil, func(s srk) error {
		return s.withSession(nil, func(session tpm2.Session) error {
			rsp, err := tpm2.Create{
				ParentHandle: tpm2.AuthHandle{Handle: s.handle, Name: s.name, Auth: session},
				InSensitive: tpm2.TPM2BSensitiveCreate{Sensitive: &tpm2.TPMSSensitiveCreate{
					UserAuth: tpm2.TPM2BAuth{Buffer: auth},
					Data:     tpm2.NewTPMUSensitiveCreate(&tpm2.TPM2BSensitiveData{Buffer: seal}),
				}},
				InPublic: tpm2.New2B(tpm2.TPMTPublic{
					Type:    tpm2.TPMAlgKeyedHash,
					NameAlg: tpm2.TPMAlgSHA256,
					ObjectAttributes: tpm2.TPMAObject{
						FixedTPM:     true,
						FixedParent:  true,
						UserWithAuth: true,
						NoDA:         false,
					},
				}),
			}.Execute(s.conn)
			if err != nil {
				return fmt.Errorf("create PIN object: %w", mapError(err))
			}
			out = &PINObject{
				Wrapped: Wrapped{Private: rsp.OutPrivate.Buffer, Public: rsp.OutPublic.Bytes()},
				SRKName: s.name.Buffer,
			}
			return nil
		}, tpm2.AESEncryption(128, tpm2.EncryptIn))
	})
	return out, err
}

// CheckPIN proves the authorization value to the TPM.
func (t *TPM) CheckPIN(pin *PINObject, auth []byte) error {
	if err := checkAuth(auth); err != nil {
		return err
	}
	return t.withSRK(pin.SRKName, func(s srk) error {
		return s.withObject(pin.Wrapped, func(h tpm2.TPMHandle, name tpm2.TPM2BName) error {
			return s.withSession(auth, func(session tpm2.Session) error {
				_, err := tpm2.Unseal{
					ItemHandle: tpm2.AuthHandle{Handle: h, Name: name, Auth: session},
				}.Execute(s.conn)
				return mapError(err)
			}, tpm2.AESEncryption(128, tpm2.EncryptOut))
		})
	})
}

// ChangePIN re-wraps the PIN object with a new authorization value. Its name
// stays the same, so keys bound to it keep working.
func (t *TPM) ChangePIN(pin *PINObject, oldAuth, newAuth []byte) (*PINObject, error) {
	if err := errors.Join(checkAuth(oldAuth), checkAuth(newAuth)); err != nil {
		return nil, err
	}
	var out *PINObject
	err := t.withSRK(pin.SRKName, func(s srk) error {
		return s.withObject(pin.Wrapped, func(h tpm2.TPMHandle, name tpm2.TPM2BName) error {
			return s.withSession(oldAuth, func(session tpm2.Session) error {
				rsp, err := tpm2.ObjectChangeAuth{
					ObjectHandle: tpm2.AuthHandle{Handle: h, Name: name, Auth: session},
					ParentHandle: tpm2.NamedHandle{Handle: s.handle, Name: s.name},
					NewAuth:      tpm2.TPM2BAuth{Buffer: newAuth},
				}.Execute(s.conn)
				if err != nil {
					return fmt.Errorf("change PIN: %w", mapError(err))
				}
				out = &PINObject{
					Wrapped: Wrapped{Private: rsp.OutPrivate.Buffer, Public: pin.Public},
					SRKName: pin.SRKName,
				}
				return nil
			}, tpm2.AESEncryption(128, tpm2.EncryptIn))
		})
	})
	return out, err
}

// NewKey creates an ECDSA P-256 signing key that can only be used after proving
// the PIN, and only for the given policyRef (the hash of the relying party ID).
// Creating a key does not require the PIN.
func (t *TPM) NewKey(pin *PINObject, policyRef [32]byte) (*Wrapped, *ecdsa.PublicKey, error) {
	policy, err := keyPolicy(pin, policyRef)
	if err != nil {
		return nil, nil, err
	}
	var key *Wrapped
	var public *ecdsa.PublicKey
	err = t.withSRK(pin.SRKName, func(s srk) error {
		return s.withSession(nil, func(session tpm2.Session) error {
			rsp, err := tpm2.Create{
				ParentHandle: tpm2.AuthHandle{Handle: s.handle, Name: s.name, Auth: session},
				InPublic:     tpm2.New2B(keyTemplate(policy)),
			}.Execute(s.conn)
			if err != nil {
				return fmt.Errorf("create signing key: %w", mapError(err))
			}
			pub, err := rsp.OutPublic.Contents()
			if err != nil {
				return fmt.Errorf("parse signing key: %w", err)
			}
			public, err = ecdsaPublic(pub)
			if err != nil {
				return err
			}
			key = &Wrapped{Private: rsp.OutPrivate.Buffer, Public: rsp.OutPublic.Bytes()}
			return nil
		})
	})
	return key, public, err
}

// KeyMatches reports whether a wrapped key claims to be one of ours for this PIN
// object and policyRef. It does not use the TPM: a forged public area passes
// here and is then rejected by the TPM when the key is loaded.
func KeyMatches(pin *PINObject, key Wrapped, policyRef [32]byte) bool {
	policy, err := keyPolicy(pin, policyRef)
	if err != nil {
		return false
	}
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](key.Public)
	if err != nil {
		return false
	}
	want := keyTemplate(policy)
	return pub.Type == want.Type && pub.NameAlg == want.NameAlg &&
		pub.ObjectAttributes == want.ObjectAttributes &&
		bytes.Equal(pub.AuthPolicy.Buffer, policy)
}

// Sign signs a SHA-256 digest and returns an ASN.1 DER ECDSA signature. The PIN
// authorization is proven in the TPM policy session that signs. The TPM resets a
// policy session when it is used, so one proof gives exactly one signature.
func (t *TPM) Sign(pin *PINObject, auth []byte, key Wrapped, policyRef, digest [32]byte) ([]byte, error) {
	if err := checkAuth(auth); err != nil {
		return nil, err
	}
	var der []byte
	err := t.withSRK(pin.SRKName, func(s srk) error {
		return s.withObject(pin.Wrapped, func(pinHandle tpm2.TPMHandle, pinName tpm2.TPM2BName) error {
			return s.withObject(key, func(keyHandle tpm2.TPMHandle, keyName tpm2.TPM2BName) error {
				// Salted, so the digest cannot be swapped on the bus.
				policy, done, err := tpm2.PolicySession(s.conn, tpm2.TPMAlgSHA256, 16, tpm2.Salted(s.handle, s.pub))
				if err != nil {
					return fmt.Errorf("start policy session: %w", err)
				}
				defer func() { _ = done() }()

				err = s.withSession(auth, func(session tpm2.Session) error {
					_, err := tpm2.PolicySecret{
						AuthHandle:    tpm2.AuthHandle{Handle: pinHandle, Name: pinName, Auth: session},
						PolicySession: policy.Handle(),
						NonceTPM:      policy.NonceTPM(), // only valid for this session
						PolicyRef:     tpm2.TPM2BNonce{Buffer: policyRef[:]},
					}.Execute(s.conn)
					return err
				})
				if err != nil {
					return fmt.Errorf("prove PIN: %w", mapError(err))
				}
				rsp, err := tpm2.Sign{
					KeyHandle:  tpm2.AuthHandle{Handle: keyHandle, Name: keyName, Auth: policy},
					Digest:     tpm2.TPM2BDigest{Buffer: digest[:]},
					Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
				}.Execute(s.conn)
				if err != nil {
					return fmt.Errorf("sign: %w", mapError(err))
				}
				sig, err := rsp.Signature.Signature.ECDSA()
				if err != nil {
					return fmt.Errorf("parse signature: %w", err)
				}
				der, err = asn1.Marshal(struct{ R, S *big.Int }{
					new(big.Int).SetBytes(sig.SignatureR.Buffer),
					new(big.Int).SetBytes(sig.SignatureS.Buffer),
				})
				return err
			})
		})
	})
	return der, err
}

// Lockout reads the dictionary-attack counters. Reading them needs no
// authorization and changes nothing.
func (t *TPM) Lockout() (Lockout, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	conn, err := t.open()
	if err != nil {
		return Lockout{}, err
	}
	defer func() { _ = conn.Close() }()

	rsp, err := tpm2.GetCapability{
		Capability:    tpm2.TPMCapTPMProperties,
		Property:      uint32(tpm2.TPMPTLockoutCounter),
		PropertyCount: 3,
	}.Execute(conn)
	if err != nil {
		return Lockout{}, fmt.Errorf("read lockout state: %w", err)
	}
	props, err := rsp.CapabilityData.Data.TPMProperties()
	if err != nil {
		return Lockout{}, err
	}
	var l Lockout
	for _, p := range props.TPMProperty {
		switch p.Property {
		case tpm2.TPMPTLockoutCounter:
			l.Failed = p.Value
		case tpm2.TPMPTMaxAuthFail:
			l.Max = p.Value
		case tpm2.TPMPTLockoutInterval:
			l.Interval = p.Value
		}
	}
	return l, nil
}

// keyPolicy is the policy digest PolicySecret(PIN object, policyRef).
func keyPolicy(pin *PINObject, policyRef [32]byte) ([]byte, error) {
	pub, err := tpm2.Unmarshal[tpm2.TPMTPublic](pin.Public)
	if err != nil {
		return nil, fmt.Errorf("parse PIN object: %w", err)
	}
	name, err := tpm2.ObjectName(pub)
	if err != nil {
		return nil, err
	}
	calc, err := tpm2.NewPolicyCalculator(tpm2.TPMAlgSHA256)
	if err != nil {
		return nil, err
	}
	err = tpm2.PolicySecret{
		AuthHandle: tpm2.NamedHandle{Name: *name},
		PolicyRef:  tpm2.TPM2BNonce{Buffer: policyRef[:]},
	}.Update(calc)
	if err != nil {
		return nil, err
	}
	return calc.Hash().Digest, nil
}

func keyTemplate(policy []byte) tpm2.TPMTPublic {
	return tpm2.TPMTPublic{
		Type:    tpm2.TPMAlgECC,
		NameAlg: tpm2.TPMAlgSHA256,
		ObjectAttributes: tpm2.TPMAObject{
			FixedTPM:            true, // never leaves this TPM
			FixedParent:         true,
			SensitiveDataOrigin: true,  // generated inside the TPM
			UserWithAuth:        false, // only the policy authorizes use
			AdminWithPolicy:     true,
			NoDA:                true, // no auth value to guess here
			SignEncrypt:         true,
		},
		AuthPolicy: tpm2.TPM2BDigest{Buffer: policy},
		Parameters: tpm2.NewTPMUPublicParms(tpm2.TPMAlgECC, &tpm2.TPMSECCParms{
			Scheme: tpm2.TPMTECCScheme{
				Scheme:  tpm2.TPMAlgECDSA,
				Details: tpm2.NewTPMUAsymScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSigSchemeECDSA{HashAlg: tpm2.TPMAlgSHA256}),
			},
			CurveID: tpm2.TPMECCNistP256,
		}),
	}
}

func ecdsaPublic(pub *tpm2.TPMTPublic) (*ecdsa.PublicKey, error) {
	parms, err := pub.Parameters.ECCDetail()
	if err != nil {
		return nil, err
	}
	point, err := pub.Unique.ECC()
	if err != nil {
		return nil, err
	}
	return tpm2.ECDSAPub(parms, point)
}

// checkAuth rejects authorization values containing zero bytes. go-tpm 0.9.8
// cuts the HMAC key at any zero byte (it should only strip trailing ones), so
// such a value would never verify.
func checkAuth(auth []byte) error {
	if len(auth) != AuthSize {
		return fmt.Errorf("authorization value must be %d bytes, got %d", AuthSize, len(auth))
	}
	if bytes.IndexByte(auth, 0) >= 0 {
		return errors.New("authorization value must not contain zero bytes")
	}
	return nil
}

func flush(conn transport.TPM, h tpm2.TPMHandle) {
	_, _ = tpm2.FlushContext{FlushHandle: h}.Execute(conn)
}

// mapError turns TPM response codes into this package's errors, keeping the
// original in the chain.
func mapError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, tpm2.TPMRCAuthFail), errors.Is(err, tpm2.TPMRCBadAuth):
		return fmt.Errorf("%w (%w)", ErrWrongPIN, err)
	case errors.Is(err, tpm2.TPMRCLockout):
		return fmt.Errorf("%w (%w)", ErrLockout, err)
	case errors.Is(err, tpm2.TPMRCPolicyFail):
		return fmt.Errorf("%w (%w)", ErrPolicy, err)
	default:
		return err
	}
}

// mapLoadError also treats any format error on TPM2_Load as a bad blob: the only
// inputs are the blob and a storage key with an empty auth value.
func mapLoadError(err error) error {
	var fmt1 tpm2.TPMFmt1Error
	if errors.As(err, &fmt1) {
		return fmt.Errorf("%w (%w)", ErrInvalidBlob, err)
	}
	return mapError(err)
}
