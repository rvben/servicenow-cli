.PHONY: build test test-e2e lint lint-windows lint-md fmt check audit msrv release install clean release-patch release-minor release-major

WINDOWS_TARGET := x86_64-pc-windows-msvc

# The fake-bridge and test-hook code is Unix-only; Windows builds without it.
ifeq ($(OS),Windows_NT)
FEATURES :=
else
FEATURES := --features test-bridge
endif

build:
	cargo build

test:
	cargo test --locked --all-targets $(FEATURES)

# Runs the ignored lifecycle suite against a Personal Developer Instance.
# Put credentials in .env.e2e (see .env.e2e.example). Afterwards, scans the
# records created during the run for references to records the suite deleted.
test-e2e:
	@set -a; \
	if [ -f .env.e2e ]; then . ./.env.e2e; fi; \
	set +a; \
	export SERVICENOW_E2E_SINCE=$$(date +%s); \
	cargo test --test e2e -- --ignored --test-threads=1 && \
	cargo test --test e2e_leftovers -- --ignored --nocapture

lint: lint-md
	cargo fmt -- --check
	cargo clippy --locked --all-targets $(FEATURES) -- -D warnings

# The native Windows code paths. The target compiles C dependencies, so run it
# on Windows (CI's Windows job) or with a host that has a Windows C toolchain;
# WINDOWS_TARGET=x86_64-pc-windows-gnu works with mingw-w64.
lint-windows:
	cargo clippy --locked --all-targets --target $(WINDOWS_TARGET) -- -D warnings

lint-md:
	uv run --locked --only-group dev rumdl check $$(git ls-files '*.md')

fmt:
	cargo fmt

# Not part of `check`: it needs network access to fetch the RustSec advisory
# database, and check runs locally (and as the vership release gate) where
# that access is not guaranteed. Run it explicitly, or via CI's security job.
audit:
	@command -v cargo-audit >/dev/null 2>&1 || cargo install cargo-audit --version 0.22.2 --locked
	cargo audit

# Reads the declared MSRV from Cargo.toml so it is not hardcoded twice.
msrv:
	$(eval MSRV := $(shell sed -n 's/^rust-version = "\(.*\)"/\1/p' Cargo.toml))
	rustup toolchain install $(MSRV) --profile minimal >/dev/null
	cargo +$(MSRV) check --locked --all-targets $(FEATURES)

check: lint test

release:
	cargo build --release

install: check release
	cp target/release/servicenow ~/.local/bin/servicenow

clean:
	cargo clean

release-patch:
	vership bump patch

release-minor:
	vership bump minor

release-major:
	vership bump major
