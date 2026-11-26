# RRCP — install dependencies and run tests across implementations.
#
# Mirrors the Dacar repository layout: a canonical Python implementation,
# a JavaScript ESM port, and (planned) a C++ port for microReticulum-class
# MCU nodes. To add a language, copy a <lang> stanza and append its targets
# to the install / test / clean dependency lists.
#
#   make                 show this help
#   make install         install dependencies for every implementation
#   make test            run tests for every implementation
#   make clean           remove build/test artifacts

PYTHON ?= python3

.PHONY: help install test clean
.PHONY: install-python test-python clean-python
.PHONY: install-js test-js clean-js
.DEFAULT_GOAL := help

help: ## Show this help
	@echo "RRCP runner"
	@echo
	@echo "Targets:"
	@echo "  install   install dependencies for every implementation"
	@echo "  test      run tests for every implementation"
	@echo "  clean     remove build/test artifacts"
	@echo
	@echo "  install-python   $(PYTHON) -m pip install -e ."
	@echo "  test-python      $(PYTHON) -m unittest discover -s tests"
	@echo "  install-js       npm install"
	@echo "  test-js          node --test"

# --- aggregators (append new -<lang> targets here) -------------------------
install: install-python install-js
test: test-python test-js
clean: clean-python clean-js

# --- python (canonical implementation) --------------------------------------
install-python: ## Install the Python package in editable mode
	cd python && $(PYTHON) -m pip install -e .

test-python: ## Run Python tests
	cd python && $(PYTHON) -m unittest discover -s tests

clean-python: ## Remove Python build/test artifacts
	cd python && rm -rf build dist *.egg-info .pytest_cache
	find python -type d -name __pycache__ -prune -exec rm -rf {} +

# --- javascript -------------------------------------------------------------
install-js: ## Install JavaScript dependencies (none today; kept for parity)
	cd javascript && npm install

test-js: ## Run JavaScript tests
	cd javascript && npm test

clean-js: ## Remove JavaScript build/test artifacts
	cd javascript && rm -rf node_modules
