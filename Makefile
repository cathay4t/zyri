CARGO ?= cargo
PYTHON ?= python3
SOAK_SECONDS ?= 60
FORMAT_PACKAGES = $(addprefix --package ,\
  zyri zyri-ipc zyri-netconf zyri-cli zyri-daemon)

.PHONY: check fmt lint test feature-matrix binary-layout dependencies deny benchmark soak packaging

check: fmt lint test feature-matrix binary-layout dependencies deny

fmt:
	$(CARGO) fmt $(FORMAT_PACKAGES) -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings
	$(CARGO) clippy --package zyri-daemon --no-default-features -- -D warnings

test:
	$(CARGO) test --workspace --all-targets --all-features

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
