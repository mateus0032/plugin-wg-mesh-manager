.PHONY: test build-local build-freebsd build-freebsd-arm64 package clean

ARCH ?= amd64
VERSION ?= 1.0.0
DIST_DIR := dist
BIN_FREEBSD := $(DIST_DIR)/wgmesh-freebsd-$(ARCH)
TARBALL := $(DIST_DIR)/opnsense-wgmesh-$(VERSION)-freebsd-$(ARCH).tar.gz

test:
	go test -race -v ./...

build-local:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(DIST_DIR)/wgmesh-local ./cmd/wgmesh

build-freebsd:
	mkdir -p $(DIST_DIR)
	GOOS=freebsd GOARCH=$(ARCH) CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN_FREEBSD) ./cmd/wgmesh
	chmod 755 $(BIN_FREEBSD)
	@echo "Binário FreeBSD ($(ARCH)) pronto em: $(BIN_FREEBSD)"

build-freebsd-arm64:
	$(MAKE) ARCH=arm64 build-freebsd

package: build-freebsd
	COPYFILE_DISABLE=1 tar --no-xattrs --exclude='.DS_Store' -czf $(TARBALL) \
		$(BIN_FREEBSD) \
		plugin-wgmesh \
		scripts/install-opnsense.sh \
		scripts/uninstall-opnsense.sh
	@echo "Pacote pronto em: $(TARBALL)"

clean:
	rm -rf $(DIST_DIR)
