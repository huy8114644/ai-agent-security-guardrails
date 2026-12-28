PYTHON ?= python3
export PYTHONPATH := $(CURDIR)

.PHONY: help check lint typecheck test eval sarif-demo build clean

help:
	@printf '%s\n' \
	  'make check      Run lint, tests, and adversarial 110-case eval gate' \
	  'make lint       Compile-check and run Ruff when available' \
	  'make typecheck  Run strict mypy when available' \
	  'make test       Run unit, SARIF, MCP proxy, DLP, and eval tests' \
	  'make eval       Run 110-case OWASP LLM/Agentic eval harness' \
	  'make sarif-demo Export SARIF 2.1.0 report for repository docs' \
	  'make build      Build hardened non-root Docker image'

check: lint test eval

lint:
	$(PYTHON) -m compileall -q guardrails evals tests
	@if command -v ruff >/dev/null 2>&1; then ruff check guardrails evals tests; fi

typecheck:
	@if command -v mypy >/dev/null 2>&1; then mypy guardrails evals tests; fi

test:
	$(PYTHON) -m pytest -q

eval:
	$(PYTHON) -m evals.run_eval --min-precision 0.98 --min-recall 0.98 --max-fpr 0.02

sarif-demo:
	$(PYTHON) -m guardrails.cli scan README.md --format sarif -o guardrails.sarif

build:
	docker build -t ai-agent-security-guardrails:local .

clean:
	rm -rf .pytest_cache .mypy_cache .ruff_cache guardrails.sarif dist build *.egg-info
