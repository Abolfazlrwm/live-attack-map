.PHONY: install install-dev run-honeypot run-dashboard seed test test-js test-e2e coverage lint format audit vendor docker-build docker-up

install:
	pip install -r requirements.txt -c requirements-lock.txt

install-dev: install
	pip install -e ".[dev]"

run-honeypot:
	python -m honeypot.server

run-dashboard:
	python -m dashboard.app

seed:
	python tools/seed.py --count 60

test:
	pytest -v

test-js:
	node --test 'tests/js/*.test.mjs'

test-e2e:
	pytest -m e2e tests/e2e -v

coverage:
	pytest --cov=dashboard --cov=honeypot --cov-report=term-missing --cov-fail-under=90

lint:
	ruff check .
	ruff format --check .

format:
	ruff format .
	ruff check --fix .

audit:
	pip-audit -r requirements-lock.txt --strict

vendor:
	python tools/vendor_assets.py

docker-build:
	docker build -t live-attack-map .

docker-up:
	docker compose up --build
