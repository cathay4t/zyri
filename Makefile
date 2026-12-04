CARGO ?= cargo
PYTHON ?= python3
SOAK_SECONDS ?= 60
FORMAT_PACKAGES = $(addprefix --package ,\
  zyri zyri-ipc zyri-netconf zyri-cli zyri-daemon)

.PHONY: check fmt lint unit-test integ-test feature-matrix \
  binary-layout dependencies deny benchmark soak packaging

check: fmt lint unit-test integ-test feature-matrix binary-layout dependencies deny

fmt:
	$(CARGO) fmt $(FORMAT_PACKAGES) -- --check
	$(CARGO) fmt --manifest-path integ_tests/Cargo.toml -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings
	$(CARGO) clippy --package zyri-daemon --no-default-features -- -D warnings
	$(CARGO) clippy --manifest-path integ_tests/Cargo.toml --all-targets -- -D warnings

unit-test:
	$(CARGO) test --workspace --all-targets --all-features

integ-test:
	$(CARGO) build --workspace --bins
	cd integ_tests && RUST_TEST_THREADS=1 \
	  ZYRI_ZYRI_BIN=$(CURDIR)/target/debug/zyri \
	  ZYRI_ZYRID_BIN=$(CURDIR)/target/debug/zyrid \
	  $(CARGO) test -- --include-ignored --test-threads=1

feature-matrix:
	$(PYTHON) scripts/check_feature_matrix.py

binary-layout:
	$(PYTHON) scripts/check_binary_layout.py

dependencies:
	$(PYTHON) -m unittest discover -s scripts -p 'test_*.py'
	$(PYTHON) scripts/check_dependency_budgets.py

deny:
	$(CARGO) deny --all-features check bans licenses sources

benchmark:
	$(PYTHON) scripts/benchmark.py

soak:
	$(PYTHON) scripts/soak.py --duration $(SOAK_SECONDS) --apply

packaging: binary-layout
