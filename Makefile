.PHONY: up down restart build logs sh test test-vulns vuln main

## Arranca todo el stack (api + floci)
up:
	docker compose up -d

## Apaga el stack
down:
	docker compose down

## Reinicia el contenedor de la API para que tome el código de la rama actual
## (app/ y tests/ están montados como volumen: no hace falta rebuild)
restart:
	docker compose restart api

## Reconstruye la imagen de la API (dependencias, Dockerfile)
build:
	docker compose build api

## Logs en vivo de la API
logs:
	docker compose logs -f api

## Shell dentro del contenedor de la API
sh:
	docker compose exec api sh

## Corre las 27 pruebas automatizadas
test:
	docker compose exec api python -m pytest -o cache_dir=/tmp/.pytest_cache -v

## Corre solo las pruebas de las 2 vulnerabilidades del walkthrough (V-01 SQLi, V-12 Command Injection)
test-vulns:
	docker compose exec api python -m pytest -o cache_dir=/tmp/.pytest_cache -v tests/test_v01_sqli.py tests/test_v12_cmd_injection.py

## Cambia a la rama vulnerable y reinicia la API con ese código
vuln:
	git checkout demo/vulnerable-poc
	docker compose restart api

## Vuelve a main y reinicia la API con el código parcheado
main:
	git checkout main
	docker compose restart api
