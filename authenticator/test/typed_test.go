package test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
	"testing"

	"davidanastasov.com/signet/dbusapi"
)

// TestTypedClient runs the typed client against the real daemon.
func TestTypedClient(t *testing.T) {
	d := deploy(t)
	d.sw.SetMaxTries(t, 32) // so that the user's limit of 8 is what counts
	ctx := context.Background()
	hash := sha256.Sum256([]byte("client data"))

	reg, err := d.client.MakeCredential(ctx, dbusapi.MakeCredentialRequest{
		RPID: "shop.example", ClientDataHash: hash[:], UserID: []byte("u1"), UserName: "eve",
		RPName: "Shop", DisplayName: "Eve Example", ResidentKey: true, Algorithms: []int64{-7},
	}, pin)
	if err != nil {
		t.Fatal(err)
	}

	found, err := d.client.Find(ctx, "shop.example", nil)
	if err != nil || len(found) != 1 || !slices.Equal(found[0].CredentialID, reg.CredentialID) || found[0].Name != "eve" ||
		found[0].UserName != "eve" || found[0].DisplayName != "Eve Example" || found[0].RPName != "Shop" {
		t.Fatalf("Find: %+v, %v", found, err)
	}

	a, err := d.client.GetAssertion(ctx, dbusapi.GetAssertionRequest{RPID: "shop.example", ClientDataHash: hash[:], CredentialID: reg.CredentialID}, pin)
	if err != nil {
		t.Fatal(err)
	}

	key, err := x509.ParsePKIXPublicKey(reg.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(append(a.AuthData, hash[:]...))
	if !ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), digest[:], a.Signature) {
		t.Error("signature does not verify")
	}

	list, err := d.client.List(ctx)
	if err != nil || len(list) != 1 || list[0].RPID != "shop.example" || list[0].UserName != "eve" {
		t.Fatalf("List: %+v, %v", list, err)
	}

	_, err = d.client.GetAssertion(ctx, dbusapi.GetAssertionRequest{RPID: "shop.example", ClientDataHash: hash[:], CredentialID: reg.CredentialID}, "wrong-pin")
	var wrong dbusapi.WrongPIN
	if !errors.As(err, &wrong) || wrong.Left != 7 {
		t.Fatalf("want WrongPIN with 7 left, got %v", err)
	}
}
