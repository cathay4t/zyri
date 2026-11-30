CARGO ?= cargo
PYTHON ?= python3

.PHONY: check fmt lint test feature-matrix binary-layout dependencies deny

check: fmt lint test feature-matrix binary-layout dependencies deny

fmt:
	$(CARGO) fmt --all -- --check

lint:
	$(CARGO) clippy --workspace --all-targets --all-features --locked -- -D warnings
	$(CARGO) clippy --package zyrid --no-default-features --locked -- -D warnings

test:
	$(CARGO) test --workspace --all-targets --all-features --locked

feature-matrix:
	$(PYTHON) scripts/check_feature_matrix.py

binary-layout:
	$(PYTHON) scripts/check_binary_layout.py

dependencies:
	$(PYTHON) -m unittest discover -s scripts -p 'test_*.py'
	$(PYTHON) scripts/check_dependency_budgets.py

deny:
	$(CARGO) deny --all-features check bans licenses sources
