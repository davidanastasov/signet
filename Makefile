# Each module builds, tests and installs itself; this runs them all.
.PHONY: build test lint install browser-test

build:
	$(MAKE) -C authenticator build
	$(MAKE) -C client build

test:
	cd dbusapi && go test -count=1 ./...
	$(MAKE) -C authenticator test
	$(MAKE) -C client test

lint:
	cd dbusapi && go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0 run ./...
	$(MAKE) -C authenticator lint
	$(MAKE) -C client lint

# Installs the service and the programs; asks for the sudo password.
install:
	$(MAKE) -C authenticator install
	$(MAKE) -C client install

# Headless Firefox and Brave, with a throwaway home, private bus and software TPM.
browser-test:
	node test/browser/run.mjs && node test/browser/cert.mjs && node test/browser/related.mjs && node test/browser/autofill.mjs && node test/browser/manager.mjs brave
