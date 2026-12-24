//go:build signettest

package service

import "os"

// testVerifySocket lets the browser tests, built with -tags signettest, stand in
// for signet-verify. There is no login session on their bus, so none is asked for.
func testVerifySocket() string { return os.Getenv("SIGNET_VERIFY_SOCKET") }
