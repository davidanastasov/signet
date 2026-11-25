package tpmtest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FakePinentry writes a pinentry stand-in to dir. Each dialog uses the next
// answer: a PIN, or OK, NOTOK or CANCEL. It returns the program and a log of
// everything sent to it.
func FakePinentry(t testing.TB, dir string, answers ...string) (program, log string) {
	t.Helper()
	program = filepath.Join(dir, "pinentry")
	log = filepath.Join(dir, "pinentry.log")
	if err := os.WriteFile(filepath.Join(dir, "answers"), []byte(strings.Join(answers, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	script := `#!/bin/sh
cd "` + dir + `" || exit 1
echo "OK hello"
while IFS= read -r line; do
	printf '%s\n' "$line" >>pinentry.log
	case $line in
	GETPIN|CONFIRM)
		answer=$(head -n 1 answers)
		sed -i 1d answers
		case $answer in
		CANCEL) echo "ERR 83886179 Operation cancelled <Pinentry>" ;;
		NOTOK) echo "ERR 83886194 Not confirmed <Pinentry>" ;;
		*)
			if [ "$line" = GETPIN ] && [ -n "$answer" ]; then
				printf 'D %s\n' "$(printf '%s' "$answer" | sed 's/%/%25/g')"
			fi
			echo OK ;;
		esac ;;
	BYE) echo OK; exit 0 ;;
	*) echo OK ;;
	esac
done
`
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil { //nolint:gosec // has to be executable
		t.Fatal(err)
	}
	return program, log
}
