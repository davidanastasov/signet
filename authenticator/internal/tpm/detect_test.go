package tpm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests use a fake sysfs directory: they never look at the machine's TPMs.
func TestDetect(t *testing.T) {
	sys := func(names ...string) string {
		dir := t.TempDir()
		for _, n := range names {
			if err := os.Mkdir(filepath.Join(dir, n), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		return dir
	}

	if got, err := detect(sys("tpmrm0")); err != nil || got != "/dev/tpmrm0" {
		t.Errorf("one TPM: got %q, %v; want /dev/tpmrm0", got, err)
	}

	if _, err := detect(sys()); err == nil || !strings.Contains(err.Error(), "no TPM found") {
		t.Errorf("no TPM: got %v", err)
	}

	if _, err := detect(filepath.Join(t.TempDir(), "missing")); err == nil || !strings.Contains(err.Error(), "no TPM found") {
		t.Errorf("no tpmrm class: got %v", err)
	}

	_, err := detect(sys("tpmrm0", "tpmrm1"))
	if err == nil || !strings.Contains(err.Error(), "/dev/tpmrm0, /dev/tpmrm1") || !strings.Contains(err.Error(), "TPM_PATH") {
		t.Errorf("two TPMs: got %v", err)
	}
}

func TestExplicitPathSkipsDetection(t *testing.T) {
	if got, err := resolvePath("unix:/nowhere"); err != nil || got != "unix:/nowhere" {
		t.Errorf("got %q, %v", got, err)
	}
}
