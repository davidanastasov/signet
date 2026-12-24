//go:build !signettest

package service

// testVerifySocket is empty in release builds: the check cannot be redirected by an environment variable.
func testVerifySocket() string { return "" }
