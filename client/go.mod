module davidanastasov.com/signet/client

go 1.27.4

require (
	davidanastasov.com/signet/dbusapi v0.0.0-00010101000000-000000000000
	github.com/godbus/dbus/v5 v5.2.4
	golang.org/x/net v0.58.0
	golang.org/x/sys v0.48.0
)

replace davidanastasov.com/signet/dbusapi => ../dbusapi
