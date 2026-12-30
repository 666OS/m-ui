.PHONY: build dist test dev status

DATA_DIR ?= .local/data
SOCKET_DIR ?= .local/run
LISTEN ?= 127.0.0.1:26660
MIHOMO_BIN ?= mihomo
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.Version=$(VERSION)

build:
	cd web && npm run build
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o ./m-ui ./cmd/m-ui

dist:
	cd web && npm run build
	rm -rf dist && mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/m-ui-linux-amd64 ./cmd/m-ui
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/m-ui-linux-arm64 ./cmd/m-ui
	cd dist && (command -v sha256sum >/dev/null 2>&1 && sha256sum m-ui-linux-amd64 m-ui-linux-arm64 || shasum -a 256 m-ui-linux-amd64 m-ui-linux-arm64) > SHA256SUMS

test:
	cd web && npm run build
	cd web && npm test
	go vet ./...
	go test -race -count=1 -v ./...

dev: build
	@mkdir -p $(DATA_DIR) $(SOCKET_DIR)
	./m-ui serve --data-dir $(DATA_DIR) --socket-dir $(SOCKET_DIR) --listen $(LISTEN) --mihomo-bin $(MIHOMO_BIN)

status:
	./m-ui status --data-dir $(DATA_DIR) --socket-dir $(SOCKET_DIR) --json
