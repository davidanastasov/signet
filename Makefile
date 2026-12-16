GOLANGCI := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
export TPM_PATH ?= tcp:127.0.0.1:2321

.PHONY: browser-test webext build test lint swtpm swtpm-stop run install refs

build:
	go build -o bin/ ./cmd/...

# Tests start their own software TPMs and ignore TPM_PATH.
test:
	env -u TPM_PATH go test -count=1 ./...

lint:
	$(GOLANGCI) run ./...

swtpm:
	@scripts/swtpm.sh start

swtpm-stop:
	@scripts/swtpm.sh stop

# The daemon on the software TPM and a private bus that stands in for the system
# bus, for trying things by hand. Point tpm-passkey at it with the printed export.
# The real TPM is only used by the installed service (make install).
run: build
	@case "$$TPM_PATH" in /dev/*) echo "make run uses the software TPM; use make install for the real one" >&2; exit 1;; esac; \
	scripts/swtpm.sh start >/dev/null; \
	bus=$$(dbus-daemon --config-file=test/bus.conf --fork --print-address); \
	echo "export DBUS_SYSTEM_BUS_ADDRESS='$$bus'"; \
	DBUS_SYSTEM_BUS_ADDRESS=$$bus TPM_PASSKEY_STATE=$(CURDIR)/.cache/state exec bin/tpm-passkeyd -idle 0

# Installs the system service; asks for the sudo password.
install: build
	sudo scripts/install-system.sh

# The reference repositories live next to this one.
refs:
	mkdir -p refs
	ln -sfn ../../linux-id refs/linux-id
	ln -sfn ../../credentialsd refs/credentialsd

webext:
	scripts/webext.sh

# Headless Firefox and Brave, with a throwaway home, private bus and software TPM.
browser-test:
	node test/browser/run.mjs && node test/browser/cert.mjs
