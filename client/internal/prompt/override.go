//go:build !signettest

package prompt

// testPinentry is empty in release builds: the dialog program cannot be swapped by an environment variable.
func testPinentry() string { return "" }
