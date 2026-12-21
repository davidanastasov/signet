package fakes

import (
	"encoding/xml"
	"maps"
	"slices"
	"testing"

	"github.com/godbus/dbus/v5/introspect"

	"davidanastasov.com/signet/dbusapi"
)

// The fake must offer exactly the methods the contract lists.
func TestMethodsMatchXML(t *testing.T) {
	var node introspect.Node
	if err := xml.Unmarshal([]byte(dbusapi.Introspection), &node); err != nil {
		t.Fatal(err)
	}

	var want []string
	for _, i := range node.Interfaces {
		if i.Name == dbusapi.Interface {
			for _, m := range i.Methods {
				want = append(want, m.Name)
			}
		}
	}

	got := slices.Collect(maps.Keys((&Authenticator{}).methods()))
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Fatalf("fake has %v, contract has %v", got, want)
	}
}
