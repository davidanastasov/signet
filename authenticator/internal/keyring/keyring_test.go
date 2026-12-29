package keyring

import (
	"testing"
	"time"
)

func TestEntry(t *testing.T) {
	e := Entry("signet-test:" + t.TempDir())
	if _, err := persistent(); err != nil {
		t.Skip("no persistent keyring here:", err)
	}

	t.Cleanup(func() { _ = e.Drop() })
	want := func(secret string) {
		t.Helper()
		if got, err := e.Get(); err != nil || string(got) != secret {
			t.Fatalf("got %q, %v, want %q", got, err, secret)
		}
	}
	want("")
	for _, s := range []string{"one", "two"} {
		if err := e.Put([]byte(s), time.Minute); err != nil {
			t.Fatal(err)
		}

		want(s)
	}

	if err := e.Drop(); err != nil {
		t.Fatal(err)
	}

	want("")
	if err := e.Drop(); err != nil {
		t.Fatal(err)
	}

	if err := e.Put([]byte("short"), time.Second); err != nil {
		t.Fatal(err)
	}

	time.Sleep(1500 * time.Millisecond)
	want("")
}
