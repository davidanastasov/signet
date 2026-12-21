package webauthn

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"

	"davidanastasov.com/signet/authenticator/internal/tpm"
)

// AAGUID identifies this authenticator model. It is the same for every user, so
// it identifies nobody. 5f1c6d0e-8a43-4b0c-9d57-2e6b7a9143c8
var AAGUID = [16]byte{
	0x5f, 0x1c, 0x6d, 0x0e, 0x8a, 0x43, 0x4b, 0x0c,
	0x9d, 0x57, 0x2e, 0x6b, 0x7a, 0x91, 0x43, 0xc8,
}

// AlgES256 is the COSE identifier of ECDSA P-256 with SHA-256.
const AlgES256 = -7

// Authenticator data flags. BE and BS stay 0: the key cannot leave this TPM.
const (
	flagUP = 1 << 0 // user present
	flagUV = 1 << 2 // user verified
	flagAT = 1 << 6 // attested credential data included
)

// ctapCBOR is the deterministic encoding CTAP 2 requires.
var ctapCBOR = func() cbor.EncMode {
	mode, err := cbor.CTAP2EncOptions().EncMode()
	if err != nil {
		panic(err)
	}

	return mode
}()

type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

func encodeCOSE(pub *ecdsa.PublicKey) ([]byte, error) {
	point, err := pub.Bytes() // 0x04 | X | Y
	if err != nil {
		return nil, err
	}

	if len(point) != 65 {
		return nil, errors.New("not a P-256 key")
	}

	return ctapCBOR.Marshal(coseKey{Kty: 2, Alg: AlgES256, Crv: 1, X: point[1:33], Y: point[33:]})
}

func encodeAuthData(rpIDHash [32]byte, flags byte, counter uint32, attested []byte) []byte {
	out := make([]byte, 0, 37+len(attested))
	out = append(out, rpIDHash[:]...)
	out = append(out, flags)
	out = binary.BigEndian.AppendUint32(out, counter)

	return append(out, attested...)
}

func encodeAttestedCredential(id []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	key, err := encodeCOSE(pub)
	if err != nil {
		return nil, err
	}

	if len(id) > 1023 {
		return nil, fmt.Errorf("credential ID is %d bytes, limit is 1023", len(id))
	}

	out := append([]byte{}, AAGUID[:]...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(id))) //nolint:gosec // checked above
	out = append(out, id...)

	return append(out, key...), nil
}

func encodeAttestation(authData []byte) ([]byte, error) {
	return ctapCBOR.Marshal(struct {
		Fmt      string   `cbor:"fmt"`
		AttStmt  struct{} `cbor:"attStmt"`
		AuthData []byte   `cbor:"authData"`
	}{Fmt: "none", AuthData: authData})
}

// wrappedIDVersion starts every credential ID that carries its own key.
const wrappedIDVersion = 1

// encodeWrappedID packs a wrapped key into a credential ID, so that nothing has
// to be stored here. It needs no MAC: the TPM rejects a modified blob.
func encodeWrappedID(key tpm.Wrapped) []byte {
	out := []byte{wrappedIDVersion}
	out = binary.BigEndian.AppendUint16(out, uint16(len(key.Private))) //nolint:gosec // TPM objects are small
	out = append(out, key.Private...)

	return append(out, key.Public...)
}

func decodeWrappedID(id []byte) (tpm.Wrapped, bool) {
	if len(id) < 3 || id[0] != wrappedIDVersion {
		return tpm.Wrapped{}, false
	}

	n := int(binary.BigEndian.Uint16(id[1:]))
	if len(id) <= 3+n {
		return tpm.Wrapped{}, false
	}

	return tpm.Wrapped{Private: id[3 : 3+n], Public: id[3+n:]}, true
}

func signedDigest(authData []byte, clientDataHash [32]byte) [32]byte {
	h := sha256.New()
	h.Write(authData)
	h.Write(clientDataHash[:])

	return [32]byte(h.Sum(nil))
}
