# Nothing is installed on this host: Go runs in a golang container, and brig runs in the brig image, a privileged container that stands in for the machine brig will run on.
#
#   make build     build brig, its plugins and the examples, in bin/
#   make generate  regenerate the *.cli.go files (cligen)
#   make lint      check the commit messages, the shell scripts, the generated files and the Go code
#   make test      the unit tests, with the race detector
#   make image     build the brig image
#   make run       a shell in a new sandbox; ARGS='-- uname -a' runs a command instead
#   make claude    Claude Code in a sandbox, in the directory WORK, this one by default; PROFILE=claude-key uses ANTHROPIC_API_KEY
#   make e2e       the end-to-end checks in e2e/, in the brig image; E2E=e2e/cli.sh runs some only
#   make cover     check the coverage of the last make test and make e2e, together
#   make dist      the files of the release VERSION, in dist/
#   make go        a shell in the Go container; CMD='go mod tidy' runs a command instead

GO_VERSION := $(shell awk '/^go /{print $$2; exit}' go.mod)
GO_IMAGE ?= golang:$(GO_VERSION)@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a
SHELLCHECK_IMAGE ?= koalaman/shellcheck@sha256:c9a9cafadb136460fb5a362f6d111427486be1762adb3493d80a56a53c1cc00f
STATICCHECK := honnef.co/go/tools/cmd/staticcheck@v0.8.2
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
IMAGE ?= brig

# Shared with the container, where a local Go install would keep them.
GO_MOD_CACHE ?= $(HOME)/go/pkg/mod
GO_BUILD_CACHE ?= $(HOME)/.cache/go-build

GO = @mkdir -p $(GO_MOD_CACHE) $(GO_BUILD_CACHE) && docker run --rm $(DOCKER_FLAGS) \
	--user $(shell id -u):$(shell id -g) \
	-v $(CURDIR):/src -w /src \
	-v $(GO_MOD_CACHE):/go/pkg/mod \
	-v $(GO_BUILD_CACHE):/cache/go-build \
	-e HOME=/tmp -e GOPATH=/tmp/go -e GOCACHE=/cache/go-build -e GOMODCACHE=/go/pkg/mod \
	-e GOTOOLCHAIN=local -e GOTELEMETRY=off -e GOFLAGS=-buildvcs=false -e CGO_ENABLED=0 \
	$(GO_IMAGE)

COVER := -cover -covermode=atomic -coverpkg=./...

.PHONY: build generate lint test image run e2e cover dist sign release-key go

build:
	$(GO) go build -o bin/ ./cmd/... ./examples/...

generate:
	$(GO) go generate ./...

LINTS := lint-commits lint-shell lint-generated lint-go lint-static lint-vulns
.PHONY: $(LINTS)

lint: $(LINTS)

lint-commits:
	ci/commits.sh

lint-shell:
	docker run --rm -v $(CURDIR):/src:ro -w /src $(SHELLCHECK_IMAGE) install.sh $(wildcard ci/*.sh e2e/*.sh)

lint-generated:
	$(GO) ci/generated.sh

lint-go:
	$(GO) sh -ec 'test -z "$$(gofmt -l . | tee /dev/stderr)"; go mod tidy -diff; go vet ./...'

lint-static:
	$(GO) go run $(STATICCHECK) ./...

lint-vulns:
	$(GO) go run $(GOVULNCHECK) ./...

test:
	rm -rf cov/unit && mkdir -p cov/unit
	$(GO) env CGO_ENABLED=1 go test -race $(COVER) ./... -args -test.gocoverdir=/src/cov/unit

image:
	docker build -t $(IMAGE) .

# runsc needs root and real mounts, so the brig image runs privileged.
run: build
	docker run --rm $(shell [ -t 0 ] && echo -it || echo -i) --privileged -v $(CURDIR)/bin/brig:/usr/local/bin/brig:ro $(IMAGE) brig run $(ARGS)

# STATE has what the profile keeps, such as brig's OAuth tokens.
WORK ?= $(CURDIR)
PROFILE ?= claude
STATE ?= $(HOME)/.local/state/brig/$(PROFILE)
.PHONY: claude
claude: build
	mkdir -p -m 700 $(STATE)
	docker run --rm $(shell [ -t 0 ] && echo -it || echo -i) --privileged -e ANTHROPIC_API_KEY -e BRIG_SOURCE=/brig \
		-v $(CURDIR)/bin/brig:/usr/local/bin/brig:ro -v $(CURDIR)/profiles:/brig/profiles:ro -v $(CURDIR)/images:/brig/images:ro \
		-v $(E2E_IMAGES):/root/.local/share/brig -v $(STATE):/root/.local/state/brig/$(PROFILE) -v $(WORK):/work -w /work \
		$(IMAGE) brig run $(PROFILE) $(ARGS)

# E2E_IMAGES keeps the claude image from one run to the next.
E2E_IMAGES ?= brig-e2e-images

# Each check runs in a container of its own, several at once with make -j.
E2E ?= $(filter-out e2e/lib.sh,$(wildcard e2e/*.sh))
RUNS := $(E2E:%=run/%)
.PHONY: e2e-build e2e-alpine $(RUNS)

e2e: $(RUNS)

e2e-build:
	rm -rf cov/e2e && mkdir -p cov/e2e
	$(GO) go build $(COVER) -o bin/cover/ ./cmd/... ./examples/... ./internal/tools/release
	$(GO) go build -o bin/cover/ ./e2e/fake
	$(GO) go test -c $(COVER) -o bin/cover/ ./internal/image

run/e2e/docker.sh: e2e-alpine

e2e-alpine:
	docker pull -q alpine:3

$(RUNS): run/%: e2e-build
	@docker run --rm --privileged \
		$(foreach b,brig brig-aws brig-git once release fake image.test,-v $(CURDIR)/bin/cover/$(b):/usr/local/bin/$(b):ro) -v $(CURDIR)/e2e:/e2e:ro -v $(CURDIR)/examples:/examples:ro \
		$(if $(filter e2e/docker.sh,$*),-v /var/run/docker.sock:/var/run/docker.sock) \
		$(if $(filter e2e/image.sh e2e/build.sh,$*),-v /root/.local/share/brig) \
		$(if $(filter e2e/claude.sh,$*),-v $(E2E_IMAGES):/root/.local/share/brig -v $(CURDIR)/profiles:/brig/profiles:ro -v $(CURDIR)/images:/brig/images:ro) \
		$(if $(filter e2e/installer.sh,$*),-v $(CURDIR)/install.sh:/install.sh:ro) \
		-v $(CURDIR)/cov/e2e:/cov -e GOCOVERDIR=/cov \
		$(IMAGE) timeout -s KILL 300 /$*

cover:
	$(GO) sh -ec 'go tool covdata textfmt -i=cov/unit,cov/e2e -o cov/all.txt; ci/coverage.sh cov/all.txt'

# VERSION goes through the environment, not a command, as a tag may be anything.
dist: DOCKER_FLAGS = -e VERSION
dist:
	$(GO) ci/dist.sh

# The release key is only in this container's environment, which has no network.
sign: DOCKER_FLAGS = -e BRIG_RELEASE_KEY --network none
sign:
	$(GO) go run ./internal/tools/release sign dist/SHA256SUMS

# A new release key: the private one goes to GitHub only, for the jobs of tags v* only.
release-key:
	echo '{"deployment_branch_policy": {"protected_branches": false, "custom_branch_policies": true}}' | \
		gh api --silent -X PUT 'repos/{owner}/{repo}/environments/release' --input -
	gh api --silent 'repos/{owner}/{repo}/environments/release/deployment-branch-policies' -f name='v*' -f type=tag
	$(GO) go run ./internal/tools/release keygen internal/release/release.pub | gh secret set BRIG_RELEASE_KEY --env release

go: DOCKER_FLAGS = $(if $(CMD),,-it)
go:
	$(GO) $(or $(CMD),bash)
