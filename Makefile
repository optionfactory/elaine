REPO_OWNER=optionfactory
REPO_NAME=elaine
SCANNER_IMAGE=ghcr.io/$(REPO_OWNER)/$(REPO_NAME)-scanner
# the number of the scanner image, after the version of elaine in its tag: 1 for a new version of elaine, one more
# when the image of the same version is published again because its tools changed
SCANNER_VERSION=1

#software versions of the scanner image

# the docker-machines release it is built on
MACHINES_VERSION=263
NODE_VERSION=26.15.0
GO_VERSION=1.27.5
RUST_VERSION=1.100.1
CARGO_OUTDATED_VERSION=0.20.0
GRYPE_VERSION=0.122.1
DOCKER_VERSION=29.10.2

#/software versions of the scanner image

SHELL=/bin/bash -o pipefail

SCANNER_BUILD=docker buildx build $(foreach v,MACHINES NODE GO RUST CARGO_OUTDATED GRYPE DOCKER,--build-arg $(v)_VERSION=$($(v)_VERSION))

define task
	@echo -e "\033[1;32m"$(1)"\033[0m"
endef

define irun
   @$(1) | sed 's/^/    /'
endef

build:
	@cargo build

build-release:
	@cargo build --release --target x86_64-unknown-linux-musl

run:
	@cargo run

install:
	@sudo cp target/x86_64-unknown-linux-musl/release/elaine /usr/local/bin/elaine

clean:
	-@rm -rf target/

check-deps:
	#cargo install cargo-edit
	@echo "checking for upgrades..."
	@echo ""
	@cargo upgrade --dry-run
	@echo ""
	@echo "checking for updates..."
	@echo ""
	@cargo update --dry-run


# the release is tagged on the commit GitHub has: only a clean tree, with master pushed
pushed:
	@git diff --quiet HEAD || { echo "uncommitted changes: commit them first"; exit 1; }
	@git fetch -q origin master
	@[ "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/master)" ] || { echo "master is not pushed: push it first"; exit 1; }

publish-github: pushed build-release
	$(eval VERSION=v$(shell cargo metadata --format-version=1 --no-deps | jq -r '.packages[0].version'))
	@cp target/x86_64-unknown-linux-musl/release/$(REPO_NAME) target/$(REPO_NAME)-linux-amd64-musl
	@cd target && sha256sum $(REPO_NAME)-linux-amd64-musl > SHA256SUMS
	@gh release create "$(VERSION)" \
		"target/$(REPO_NAME)-linux-amd64-musl" \
		"target/SHA256SUMS" \
		--repo "$(REPO_OWNER)/$(REPO_NAME)" \
		--title "$(VERSION)" \
		--target "master" \
		--notes ""
	-@rm target/$(REPO_NAME)-linux-amd64-musl target/SHA256SUMS

# the latest version that can be pulled, which comes some days after the release: $3 is the image, $4 what follows the version in its tags
define check_updates_docker_hub
	@latest=$$(curl -s 'https://hub.docker.com/v2/repositories/$3/tags?page_size=100&name=$4' | jq -r '.results[].name' | grep -Po '^v?\K[0-9]+\.[0-9]+\.[0-9]+(?=$4$$)' | sort -V | tail -1); \
	[ "$2" = "$$latest" ] && symbol="\033[1;32m✓\033[0m" || symbol="\033[1;31m✗\033[0m"; \
	printf "%b %-25s: current: %-20s latest: %s\n" "$$symbol" "$1" "$2" "$$latest"
endef

# $3 is a command that prints the latest version
define check_updates_command
	@latest=$$($3); \
	[ "$2" = "$$latest" ] && symbol="\033[1;32m✓\033[0m" || symbol="\033[1;31m✗\033[0m"; \
	printf "%b %-25s: current: %-20s latest: %s\n" "$$symbol" "$1" "$2" "$$latest"
endef

MACHINES_LATEST=curl -s 'https://hub.docker.com/v2/repositories/optionfactory/debian13-jdk25-builder/tags?page_size=100' | jq -r '.results[].name | select(test("^[0-9]+$$"))' | sort -n | tail -1
# the latest long term support release
NODE_LATEST=curl -s https://nodejs.org/dist/index.json | jq -r 'map(select(.lts))[0].version | ltrimstr("v")'
CARGO_OUTDATED_LATEST=curl -s -A elaine-check-updates https://crates.io/api/v1/crates/cargo-outdated | jq -r .crate.max_stable_version

check-updates:
	$(call check_updates_command,docker-machines,$(MACHINES_VERSION),$(MACHINES_LATEST))
	$(call check_updates_command,node,$(NODE_VERSION),$(NODE_LATEST))
	$(call check_updates_docker_hub,go,$(GO_VERSION),library/golang,-trixie)
	$(call check_updates_docker_hub,rust,$(RUST_VERSION),library/rust,-slim-trixie)
	$(call check_updates_command,cargo-outdated,$(CARGO_OUTDATED_VERSION),$(CARGO_OUTDATED_LATEST))
	$(call check_updates_docker_hub,grype,$(GRYPE_VERSION),anchore/grype,)
	$(call check_updates_docker_hub,docker,$(DOCKER_VERSION),library/docker,-cli)

build-scanner: build-release
	$(call task,building the scanner image)
	$(call irun,$(SCANNER_BUILD) --tag $(SCANNER_IMAGE):dev --load .)

# every tool the scanners call answers, as the user of the scan
test-scanner:
	$(call task,running the tools of the scanner image)
	$(call irun,docker run --rm $(SCANNER_IMAGE):dev sh -ec 'elaine --version; mvn -v; node --version; npm --version; go version; cargo --version; cargo outdated --version; grype version; docker buildx version')

# --no-cache: cached layers would otherwise ship stale tools. the push reuses that fresh cache, so the tested image is the pushed one.
# needs a login on ghcr.io that can write packages:
# gh auth refresh -s write:packages && gh auth token | docker login ghcr.io -u <github user> --password-stdin
publish-scanner: pushed build-release
	$(eval VERSION=$(shell cargo metadata --format-version=1 --no-deps | jq -r '.packages[0].version'))
	$(call task,building the scanner image from scratch)
	$(call irun,$(SCANNER_BUILD) --no-cache --tag $(SCANNER_IMAGE):dev --load .)
	$(MAKE) test-scanner
	$(call task,pushing tags: $(VERSION)-$(SCANNER_VERSION) $(VERSION) latest)
	$(call irun,$(SCANNER_BUILD) --sbom=true --provenance=mode=max --push $(foreach t,$(VERSION)-$(SCANNER_VERSION) $(VERSION) latest,--tag $(SCANNER_IMAGE):$(t)) .)
