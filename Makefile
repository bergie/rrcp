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
#   make release V=1.8.1 cut a version (tests + bumps + commit)
#   make publish         publish PyPI + npm
#   make publish-dry     validate packaging without uploading

# Prefer a local virtualenv when present (Homebrew Pythons are PEP 668
# externally managed and refuse editable installs).
PYTHON ?= $(if $(wildcard .venv/bin/python),$(CURDIR)/.venv/bin/python,python3)

.PHONY: help install test clean release publish publish-dry
.PHONY: install-python test-python clean-python
.PHONY: install-js test-js clean-js
.PHONY: test-cpp clean-cpp
.PHONY: release-python release-python-dry
.PHONY: release-js release-js-dry
.DEFAULT_GOAL := help

help: ## Show this help
	@echo "RRCP runner"
	@echo
	@echo "Targets:"
	@echo "  install   install dependencies for every implementation"
	@echo "  test      run tests for every implementation"
	@echo "  clean     remove build/test artifacts"
	@echo
	@echo "  install-python   $(PYTHON) -m pip install -e .[test]"
	@echo "  test-python      $(PYTHON) -m unittest discover -s tests"
	@echo "  install-js       npm install"
	@echo "  test-js          node --test"
	@echo "  test-cpp         cmake + ctest in cpp/"
	@echo
	@echo "  release          cut a version: make release V=1.8.1 (tests + bumps + commit)"
	@echo "  publish-dry      validate all without uploading"
	@echo "  release-python   twine upload to PyPI  (release-python-dry validates)"
	@echo "  release-js       npm publish          (release-js-dry validates)"

# --- aggregators (append new -<lang> targets here) -------------------------
install: install-python install-js
test: test-python test-js test-cpp
clean: clean-python clean-js clean-cpp

# --- python (canonical implementation) --------------------------------------
install-python: ## Install the Python package in editable mode (with the test extras)
	cd python && $(PYTHON) -m pip install -e .[test]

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

# --- cpp (microReticulum-class MCU nodes) -----------------------------------
# The C++ port is header+source only: native tests run through CMake + Unity,
# embedded compile checks through PlatformIO (cpp/platformio.ini).

test-cpp: ## Build and run the C++ (native) test suites
	cd cpp && cmake -B build -S . >/dev/null && cmake --build build -j && ctest --test-dir build --output-on-failure

clean-cpp: ## Remove C++ build/test artifacts
	rm -rf cpp/build cpp/.pio

# --- release ----------------------------------------------------------------
# Publish per implementation. Each has a -dry twin that validates packaging
# (builds artifacts, runs metadata checks) WITHOUT uploading anything.
#
#   make release V=1.8.1     cut a version (tests + bumps + commit)
#   make publish-dry         validate all without uploading
#
# Toolchain on PATH: python (-m build, twine), npm.
#
# npm: prerelease versions need a dist-tag, so NPM_DIST_TAG defaults to "rc".
#      For a stable release run: make release-js NPM_DIST_TAG=latest
#      Provenance is opt-in via NPM_PUBLISH_FLAGS (used by CI, not local).
#
# PyPI: `release-python` uses twine with local creds (~/.pypirc or TWINE_*).
#       CI instead builds via release-python-dry and uploads through OIDC
#       trusted publishing (pypa/gh-action-pypi-publish, no token).
#
# Versions must be bumped in lockstep: python/pyproject.toml and
# javascript/package.json.

NPM_DIST_TAG ?= rc
NPM_PUBLISH_FLAGS ?= --access public

publish: release-python release-js
publish-dry: release-python-dry release-js-dry

release: ## Cut a version: run tests, bump manifests, stamp changelog, commit
	@if [ -z "$(V)" ]; then \
		echo "Usage: make release V=1.8.1  (or: node scripts/release.js 1.8.1)"; \
		exit 1; \
	fi
	node scripts/release.js $(V)


release-python: ## Build sdist+wheel and upload to PyPI (twine)
	cd python && rm -rf dist && $(PYTHON) -m build && $(PYTHON) -m twine upload dist/*

release-python-dry: ## Build sdist+wheel and validate metadata (twine check)
	cd python && rm -rf dist && $(PYTHON) -m build && $(PYTHON) -m twine check dist/*

release-js: ## Publish to npm with dist-tag $(NPM_DIST_TAG)
	cd javascript && npm publish $(NPM_PUBLISH_FLAGS) --tag $(NPM_DIST_TAG)

release-js-dry: ## Validate npm packaging without uploading
	cd javascript && npm publish --dry-run --tag $(NPM_DIST_TAG)
