package dbusapi

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/godbus/dbus/v5"
)

// Client calls the service. The native host and the command line tool use it.
type Client struct{ conn *dbus.Conn }

// NewClient uses a bus connection, which it closes on Close.
func NewClient(conn *dbus.Conn) *Client { return &Client{conn} }

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Call calls a method and stores its answer in out, unless out is nil.
func (c *Client) Call(ctx context.Context, method string, out any, args ...any) error {
	call := c.conn.Object(Name, Path).CallWithContext(ctx, Interface+"."+method, 0, args...)
	if out == nil {
		return call.Err
	}
	return call.Store(out)
}

// CallWithPINs calls a method with args followed by one pipe per PIN.
func (c *Client) CallWithPINs(ctx context.Context, method string, out any, args []any, pins ...string) error {
	for _, pin := range pins {
		f, err := PINPipe(pin)
		if err != nil {
			return err
		}
		defer func(f *os.File) { _ = f.Close() }(f)
		args = append(args, FD(f))
	}
	return c.Call(ctx, method, out, args...)
}

// ErrorName returns the short name of an error from the service, such as
// "PinInvalid", or "" if err is not one.
func ErrorName(err error) string {
	var de dbus.Error
	if !errors.As(err, &de) {
		return ""
	}
	name, _ := strings.CutPrefix(de.Name, errorPrefix)
	if name == de.Name {
		return ""
	}
	return name
}
