# Sentinel — build and dev helpers
.PHONY: build test lint all help

help:
	@echo "make build  — minified static files (the same set Sentinel and the package produce)"
	@echo "make test   — full test suite"
	@echo "make lint   — ruff"
	@echo "make all    — lint + build + test"

build:
	@python3 -m sentinel.assets

test:
	@SENTINEL_DB_DIR=$${SENTINEL_DB_DIR:-$$(mktemp -d)} python3 -m pytest tests/ -q

lint:
	@ruff check sentinel/

all: lint build test
