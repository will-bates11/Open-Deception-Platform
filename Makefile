.PHONY: install run test lint format check clean

install:
	pip install -r requirements.txt

run:
	uvicorn api.app:app --host 0.0.0.0 --port 5000 --reload

test:
	python -m pytest tests/ -v

lint:
	ruff check .

format:
	ruff format .

check: lint test

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type f -name "*.pyc" -delete 2>/dev/null || true
	rm -rf .pytest_cache .ruff_cache
