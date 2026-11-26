GOLANGCI := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
export TPM_PATH ?= tcp:127.0.0.1:2321

.PHONY: browser-test webext build test lint swtpm swtpm-stop run refs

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

# Uses the software TPM unless TPM_PATH says otherwise. Allows busctl, for trying
# the interface by hand. State goes to .cache when on the software TPM.
run: build
	@case "$$TPM_PATH" in /dev/*) ;; *) scripts/swtpm.sh start >/dev/null; export TPM_PASSKEY_STATE=$(CURDIR)/.cache/state ;; esac; \
	exec bin/tpm-passkeyd -allow /usr/bin/busctl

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
