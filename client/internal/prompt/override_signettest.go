//go:build signettest

package prompt

import "os"

// testPinentry lets end-to-end tests, built with -tags signettest, supply a fake dialog program.
func testPinentry() string { return os.Getenv("SIGNET_PINENTRY") }
