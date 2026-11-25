package dbusapi

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/godbus/dbus/v5"
)

// Callers decides which programs may use the service.
//
// The check is by executable, which is a hurdle and not a boundary: a process of
// the same user can run code inside an allowed program (LD_PRELOAD, ptrace), or
// connect first and then exec an allowed program. docs/design.md has the
// details. What stops such a process from signing in
// is the PIN.
type Callers struct{ allowed []string }

// NewCallers returns a check for a list of executables. Unless insecure is set,
// each must be writable by root only, as otherwise any process of the user could
// replace it.
func NewCallers(paths []string, insecure bool) (*Callers, error) {
	var c Callers
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			return nil, fmt.Errorf("allowed caller: %w", err)
		}
		if !filepath.IsAbs(real) {
			return nil, fmt.Errorf("allowed caller %s is not an absolute path", p)
		}
		if !insecure {
			if err := rootOnly(real); err != nil {
				return nil, fmt.Errorf("allowed caller: %w", err)
			}
		}
		c.allowed = append(c.allowed, real)
	}
	return &c, nil
}

// rootOnly checks that only root can change a file or any directory above it.
func rootOnly(path string) error {
	for {
		info, err := os.Stat(path)
		if err != nil {
			return err
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return errors.New("cannot read file owner")
		}
		if st.Uid != 0 || info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s can be changed by someone other than root", path)
		}
		parent := filepath.Dir(path)
		if parent == path {
			return nil
		}
		path = parent
	}
}

// check returns the executable of a connection if it is allowed.
func (c *Callers) check(conn *dbus.Conn, sender string) (string, error) {
	var creds map[string]dbus.Variant
	err := conn.BusObject().Call("org.freedesktop.DBus.GetConnectionCredentials", 0, sender).Store(&creds)
	if err != nil {
		return "", fmt.Errorf("caller credentials: %w", err)
	}
	uid, ok := creds["UnixUserID"].Value().(uint32)
	if !ok || int(uid) != os.Getuid() {
		return "", errors.New("caller is a different user")
	}
	pid, ok := creds["ProcessID"].Value().(uint32)
	if !ok {
		return "", errors.New("caller has no process ID")
	}
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		return "", fmt.Errorf("caller executable: %w", err)
	}
	// If the connection is still there, the process ID was not reused meanwhile.
	var alive bool
	err = conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, sender).Store(&alive)
	if err != nil || !alive {
		return "", errors.New("caller is gone")
	}
	if !slices.Contains(c.allowed, exe) {
		return "", fmt.Errorf("%s is not an allowed caller", exe)
	}
	return exe, nil
}
