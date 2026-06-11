ENGINE ?= docker
IMAGE  ?= netdiag:latest
PLATFORMS ?= linux/amd64,linux/arm64

.PHONY: venv install lint fmt test build docker-build docker-build-binary clean

venv:
	python3 -m venv .venv

install:
	. .venv/bin/activate && pip install -e . pytest ruff pyinstaller

lint:
	. .venv/bin/activate && ruff check src tests

fmt:
	. .venv/bin/activate && ruff check --fix src tests

test:
	. .venv/bin/activate && pytest

build:
	. .venv/bin/activate && pyinstaller --onefile --name netdiag \
		--paths src src/netdiag/__main__.py
	@echo "binary at dist/netdiag"

docker-build:
	$(ENGINE) buildx build --platform $(PLATFORMS) -t $(IMAGE) .

docker-build-binary:
	$(ENGINE) build --build-arg TARGETARCH=$$(uname -m) -t $(IMAGE)-local .
	$(ENGINE) create --name netdiag-extract $(IMAGE)-local
	$(ENGINE) cp netdiag-extract:/usr/local/bin/netdiag ./dist/netdiag
	$(ENGINE) rm netdiag-extract

clean:
	rm -rf build dist *.spec .pytest_cache .ruff_cache
