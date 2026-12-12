.PHONY: local-up local-admin local-stop

local-up:
	@docker compose up --build --wait || { echo "Check docker compose ps -a. For a busy port, see Stop, restart or diagnose in README.md."; exit 1; }
	@docker compose exec -T auth python /quickstart/local.py links

local-admin:
	docker compose exec auth python /quickstart/local.py admin

local-stop:
	docker compose down
