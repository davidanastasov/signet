// Command signet-verify checks a user's face, or whatever else the PAM service
// "signet" asks for. systemd starts one for each connection to its socket,
// which only signetd may open, so that the camera and the recognition code stay
// out of the process that holds the TPM.
//
// The caller sends a user ID and a newline, keeps its side open, and reads "ok"
// or "no". Closing the connection cancels the check.
package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
)

func main() {
	err := serve(os.Stdin, os.Stdout, func(name string) error { return authenticate(name, "") }, func() { os.Exit(0) })
	if err != nil {
		fmt.Fprintln(os.Stderr, "signet-verify:", err) // the journal; the caller only learns "no"
	}
}

// serve answers one request. cancelled is called if the caller hangs up during
// the check: the process then exits, and systemd kills what PAM started.
func serve(in io.Reader, out io.Writer, check func(name string) error, cancelled func()) error {
	r := bufio.NewReader(io.LimitReader(in, 16))
	name, err := readUser(r)
	if err == nil {
		go func() {
			_, _ = io.Copy(io.Discard, in)
			cancelled()
		}()
		err = check(name)
	}

	answer := "ok\n"
	if err != nil {
		answer = "no\n"
	}

	if _, werr := io.WriteString(out, answer); werr != nil {
		return werr
	}

	return err
}

func readUser(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", fmt.Errorf("read user ID: %w", err)
	}

	uid, err := strconv.ParseUint(strings.TrimSuffix(line, "\n"), 10, 32)
	if err != nil {
		return "", err
	}

	u, err := user.LookupId(strconv.FormatUint(uid, 10))
	if err != nil {
		return "", err
	}

	return u.Username, nil
}
