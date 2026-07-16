.PHONY: install dev-install run test lint format check clean setup

install:
	pip install --require-hashes -r requirements.lock

dev-install: install
	pip install --require-hashes -r dev-requirements.lock

run:
	uvicorn api.app:app --host 0.0.0.0 --port 5000 --reload

test:
	python -m pytest tests/ -v --tb=short \
		--cov=core --cov=api --cov=honeypots \
		--cov-report=term-missing \
		--cov-fail-under=75

lint:
	ruff check .

format:
	ruff format .

check: lint test

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .ruff_cache

setup:
	python scripts/configure_env.py
