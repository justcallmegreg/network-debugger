ENGINE ?= docker
IMAGE  ?= netdiag:latest
PLATFORMS ?= linux/amd64,linux/arm64

.DEFAULT_GOAL := help
.PHONY: help venv install lint fmt test build docker-build docker-build-binary clean

help:  ## Show this help
	@echo "netdiag — make targets:"
	@echo
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "} {printf "  \033[36m%-20s\033[0m %s\n", $$1, $$2}'
	@echo
	@echo "Variables: ENGINE=$(ENGINE) IMAGE=$(IMAGE) PLATFORMS=$(PLATFORMS)"
	@echo "  e.g. make docker-build ENGINE=podman"

venv:  ## Create the .venv virtual environment
	python3 -m venv .venv

install:  ## Install the package (editable) + dev/build tools into .venv
	. .venv/bin/activate && pip install -e . pytest ruff pyinstaller

lint:  ## Run ruff lint checks over src and tests
	. .venv/bin/activate && ruff check src tests

fmt:  ## Auto-fix lint issues with ruff
	. .venv/bin/activate && ruff check --fix src tests

test:  ## Run the test suite (integration tests excluded by default)
	. .venv/bin/activate && pytest

build:  ## Build the self-contained binary -> dist/netdiag
	. .venv/bin/activate && pyinstaller --onefile --name netdiag \
		--paths src src/netdiag/__main__.py
	@echo "binary at dist/netdiag"

docker-build:  ## Build a multi-arch (amd64+arm64) image via ENGINE
	$(ENGINE) buildx build --platform $(PLATFORMS) -t $(IMAGE) .

docker-build-binary:  ## Build host-arch image and extract the binary to dist/
	$(ENGINE) build --build-arg TARGETARCH=$$(uname -m) -t $(IMAGE)-local .
	$(ENGINE) create --name netdiag-extract $(IMAGE)-local
	$(ENGINE) cp netdiag-extract:/usr/local/bin/netdiag ./dist/netdiag
	$(ENGINE) rm netdiag-extract

clean:  ## Remove build artifacts and caches
	rm -rf build dist *.spec .pytest_cache .ruff_cache
