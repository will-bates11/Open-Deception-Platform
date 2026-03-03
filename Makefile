.PHONY: install run test lint format check clean setup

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

setup:
	@if [ ! -f .env ]; then \
		cp .env.example .env; \
		echo "Created .env from .env.example"; \
	else \
		echo ".env already exists, skipping copy"; \
	fi
	@JWT_SECRET=$$(python -c "import secrets; print(secrets.token_urlsafe(32))"); \
	sed -i "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=$$JWT_SECRET|" .env; \
	echo "Generated random JWT_SECRET_KEY in .env"
