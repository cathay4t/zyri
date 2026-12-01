CARGO ?= cargo
PYTHON ?= python3
FORMAT_PACKAGES = $(addprefix --package ,\
  zyri-model zyri-proto zyri-client zyri-engine zyri-linux zyri-wifi \
  zyri-dns zyri-ovs zyri-macsec zyri-ipsec zyri-testlib zyri zyrid)

.PHONY: check fmt lint test feature-matrix binary-layout dependencies deny

check: fmt lint test feature-matrix binary-layout dependencies deny

fmt:
	$(CARGO) fmt $(FORMAT_PACKAGES) -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --all-features -- -D warnings
	$(CARGO) clippy --package zyrid --no-default-features -- -D warnings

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
