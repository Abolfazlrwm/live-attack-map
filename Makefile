.PHONY: install install-dev lock run-honeypot run-dashboard seed test test-js test-e2e coverage lint format audit vendor docker-build docker-up

install:
	pip install --require-hashes -r requirements-lock.txt

install-dev:
	pip install --require-hashes -r requirements-dev-lock.txt
	pip install --no-deps -e .

lock:
	uv pip compile requirements.txt --universal --python-version 3.10 --generate-hashes --no-header -o requirements-lock.txt
	uv pip compile requirements-dev.in --universal --python-version 3.10 --generate-hashes --no-header -c requirements-lock.txt -o requirements-dev-lock.txt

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
	pip-audit -r requirements-lock.txt --require-hashes --disable-pip --strict

vendor:
	python tools/vendor_assets.py

docker-build:
	docker build -t live-attack-map .

docker-up:
	docker compose up --build
