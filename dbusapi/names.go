// Package dbusapi is the contract between the authenticator service and its
// clients: the bus and error names, the interface XML, the PIN pipe and a
// client. The service itself lives elsewhere.
package dbusapi

import (
	_ "embed"

	"github.com/godbus/dbus/v5"
)

// Names on the bus.
const (
	Name      = "io.github.davidanastasov.TpmPasskey1"
	Interface = Name
	Path      = dbus.ObjectPath("/io/github/davidanastasov/TpmPasskey1")

	ErrorPrefix = Name + ".Error."
)

//go:embed io.github.davidanastasov.TpmPasskey1.xml
var Introspection string // the interface, as the service serves it
