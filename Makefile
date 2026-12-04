# Common tasks. Requires Python 3.14, Node.js 22+, and (for the runtime smoke test) Docker.
PY      ?= python3.14
VENV    := .venv
BIN     := $(VENV)/bin
CDK     := npx cdk
EGRESS  ?= isolated

export JSII_SILENCE_WARNING_DEPRECATED_NODE_VERSION := 1
export CDK_DISABLE_CLI_TELEMETRY := 1

.PHONY: install lint test test-unit test-infra smoke synth deploy demo test-integration destroy clean

install:
	$(PY) -m venv $(VENV)
	$(BIN)/pip install -q --upgrade pip
	$(BIN)/pip install -q -r requirements.txt -r requirements-dev.txt
	npm install --no-fund --no-audit

lint:
	$(BIN)/ruff check .
	$(BIN)/ruff format --check .
	$(BIN)/bandit -q -r control_plane runtime infra -x tests -s B101,B104,B310,B404,B603

test: test-unit test-infra

test-unit:
	$(BIN)/python -m pytest tests/unit -q

test-infra:
	$(BIN)/python -m pytest tests/infra -q

smoke:
	./scripts/runtime_smoke.sh

synth:
	$(CDK) synth --quiet -c egressMode=$(EGRESS)

deploy:
	$(CDK) deploy --all --require-approval broadening -c egressMode=$(EGRESS)

demo:
	$(BIN)/python scripts/demo_bootstrap.py

test-integration:
	RUN_INTEGRATION=1 $(BIN)/python -m pytest tests/integration/test_isolation.py -v

destroy:
	$(CDK) destroy --all

clean:
	rm -rf cdk.out cdk.out.test .pytest_cache .ruff_cache
