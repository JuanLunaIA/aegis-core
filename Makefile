# Aegis Core — developer targets
.PHONY: help install dev lint type security test test-cov smoke build-rust clean

PYTHON   := python3
PIP      := pip install
PYTEST   := pytest
RUFF     := ruff
MYPY     := mypy
BANDIT   := bandit

help:
	@echo "Available targets:"
	@echo "  install     Install runtime dependencies"
	@echo "  dev         Install development dependencies"
	@echo "  lint        Run ruff linter and format check"
	@echo "  type        Run mypy strict"
	@echo "  security    Run bandit SAST scan"
	@echo "  test        Run the test suite"
	@echo "  test-cov    Run tests with coverage"
	@echo "  smoke       Run scripts/smoke_test.sh against a local server"
	@echo "  build-rust  Build the optional Rust extension"
	@echo "  clean       Remove build artifacts"

install:
	$(PIP) -e .

dev:
	$(PIP) -e ".[dev]"

lint:
	$(RUFF) check .
	$(RUFF) format --check .

type:
	$(MYPY) --strict aegis
	$(MYPY) --strict --explicit-package-bases --follow-imports=silent aegis_server

security:
	$(BANDIT) -r aegis/ aegis_server/ -c pyproject.toml -lll

test:
	$(PYTEST) tests/ -v

test-cov:
	$(PYTEST) tests/ -v --cov=aegis --cov-report=term-missing

smoke:
	chmod +x scripts/smoke_test.sh
	./scripts/smoke_test.sh

build-rust:
	@command -v maturin >/dev/null 2>&1 || { echo "maturin not found: pip install maturin"; exit 1; }
	cd aegis_rust_v2 && maturin develop --release
	cp aegis_rust_v2/target/release/libaegis_rust.so aegis/proxy/aegis_rust.so

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; true
	find . -name '*.pyc' -delete 2>/dev/null; true
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov coverage.xml .coverage
	rm -rf dist/ build/ *.egg-info/
