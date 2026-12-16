GOLANGCI := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0

.PHONY: build test lint install install-host

build:
	go build -o build/ ./cmd/...
	webext/build.sh

test:
	go test -count=1 ./...

lint:
	$(GOLANGCI) run ./...

# The two programs, for every user; asks for the sudo password.
install: build
	sudo install -m755 build/signet build/signet-host /usr/local/bin/
	sudo rm -f /usr/local/bin/tpm-passkey /usr/local/bin/tpm-passkey-host

# Tells this user's browsers where the native host is.
install-host:
	./install-host.sh /usr/local/bin/signet-host
