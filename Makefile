.PHONY: help fmt lint test check-rust check-ui check-all

help:
	@echo "gbridge developer targets:"
	@echo "  make fmt        - Check formatting (Rust + UI)"
	@echo "  make lint       - Run linters (clippy, eslint, tsc)"
	@echo "  make test       - Run unit tests (Rust + UI)"
	@echo "  make check-all  - Run all local checks"

fmt:
	cd core && cargo fmt --all -- --check
	cd desktop-ui && npm run format:check

lint:
	cd core && cargo clippy --workspace --all-targets -- -D warnings
	cd desktop-ui && npm run lint && npm run typecheck

test:
	cd core && cargo test --workspace
	cd desktop-ui && npm test

check-rust:
	cd core && cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace

check-ui:
	cd desktop-ui && npm run format:check && npm run lint && npm run typecheck && npm test && npm run build

check-all: check-rust check-ui
