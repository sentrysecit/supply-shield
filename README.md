# Supply-Shield

Supply-Shield es un *dependency firewall*: un proxy de registros de paquetes (npm y PyPI) por el que pasan todas las descargas de dependencias del equipo.

Funciona como **registry mirror**: los clientes apuntan `registry=` (en `.npmrc`) o `index-url` (en `pip.conf`) al proxy. No es un proxy HTTPS con MITM. Para cada paquete solicitado, Supply-Shield:

- consulta vulnerabilidades conocidas en [OSV.dev](https://osv.dev),
- detecta posibles casos de typosquatting,
- aplica políticas de bloqueo,
- cachea los resultados,
- y genera SBOMs en formato CycloneDX.

## Estado del proyecto

🚧 **En construcción.** Hoy están la aplicación FastAPI con `/healthz` y `/readyz`, los modelos compartidos (`core/`), la caché en memoria, la autenticación por proyecto, el motor de políticas (`policy/`, ver [docs/policy.md](docs/policy.md)), la API de administración (`api/admin/`, ver [docs/admin-api.md](docs/admin-api.md)), el detector de typosquatting (`analyzers/typosquatting/`, ver [docs/typosquatting.md](docs/typosquatting.md)), el espejo de PyPI (`proxy/pypi/`, ver [docs/pypi.md](docs/pypi.md)) y las herramientas de calidad (hooks, CI y ADRs). El espejo de npm, los detectores de vulnerabilidades y el motor de evaluación todavía no están implementados: las rutas del proxy aún no aplican bloqueos.

## Requisitos

- [uv](https://docs.astral.sh/uv/) (instala y gestiona Python 3.13 por ti)
- [Docker](https://docs.docker.com/get-docker/) con Docker Compose
- Git
- `make` (opcional; en Windows puedes usar los comandos `uv run` equivalentes de más abajo)

## Arranque rápido

```bash
git clone <url-del-repositorio> && cd supply-shield
uv sync
uv run pre-commit install
cp .env.example .env
uv run uvicorn supply_shield.main:create_app --factory --reload
```

La API queda en <http://localhost:8000>; prueba `curl localhost:8000/healthz` o abre <http://localhost:8000/docs> (solo con `SUPPLY_SHIELD_EXPOSE_DOCS=true`; por defecto, también en `.env.example`, está cerrado).

Con `make`, los pasos 2 y 3 son `make install` y el paso 5 es `make run`.

## Comandos del día a día

| `make`                  | Equivalente sin `make` (Windows)                                              | Qué hace                                                 |
| ----------------------- | ----------------------------------------------------------------------------- | -------------------------------------------------------- |
| `make help`             | —                                                                             | Lista los comandos disponibles (target por defecto)      |
| `make install`          | `uv sync` y luego `uv run pre-commit install`                                 | Instala dependencias y hooks de Git                      |
| `make run`              | `uv run uvicorn supply_shield.main:create_app --factory --reload`             | Levanta la API con recarga automática                    |
| `make lint`             | `uv run ruff check` y `uv run ruff format --check`                            | Linter y verificación de formato                         |
| `make format`           | `uv run ruff check --fix` y `uv run ruff format`                              | Corrige y formatea el código                             |
| `make typecheck`        | `uv run mypy`                                                                 | Chequeo de tipos estricto                                |
| `make test`             | `uv run pytest -m "not integration"`                                          | Pruebas unitarias                                        |
| `make test-integration` | `uv run pytest -m integration`                                                | Pruebas de integración                                   |
| `make cov`              | `uv run pytest -m "not integration" --cov --cov-report=term-missing --cov-report=xml` | Pruebas unitarias con cobertura (mínimo 80 %)  |
| `make pentest`          | `uv run pytest tests/pentest -m pentest -q`                                 | Pruebas de pentest (solo local, sin red)               |
| `make demo`             | `uv run python scripts/demo.py`                                             | Demo final contra el laboratorio aislado (necesita Docker)|
| `make security`         | `uv run bandit -c pyproject.toml -r src bench` y los dos comandos de auditoría (\*) | Análisis estático de seguridad y auditoría de dependencias |
| `make check`            | `lint`, `typecheck`, `security` y `cov`, en ese orden                         | Todo lo que valida la CI                                 |
| `make eval-typosquatting` | `uv run python eval/typosquatting/evaluate.py`                              | Mide el detector de typosquatting y reescribe `docs/results/typosquatting/` |
| `make bench`            | `uv run python bench/run.py`                                                  | Mide la latencia del proxy frente a ir directo al registro y reescribe `docs/results/latencia.md` (ver [bench/README.md](bench/README.md)) |
| `make up`               | `docker compose up -d --build`                                                | Construye la imagen, aplica las migraciones y levanta los servicios |
| `make down`             | `docker compose down`                                                         | Detiene los servicios                                    |
| `make clean`            | —                                                                             | Borra cachés y artefactos generados                      |

(\*) Auditoría de las dependencias bloqueadas en `uv.lock`:

```bash
uv export --locked --no-emit-project --format requirements-txt --output-file requirements-audit.txt
uv run pip-audit --requirement requirements-audit.txt --require-hashes --disable-pip
```

`requirements-audit.txt` es un archivo temporal ignorado por Git; la única fuente de verdad de las dependencias es `pyproject.toml` + `uv.lock`.

> `make test-integration` termina con "no tests collected" (código 5) mientras `tests/integration/` siga vacío.

> Las pruebas de pentest que reproducen hallazgos Media o Alta viven en `tests/pentest/private/` (ignorado por Git) y no se publican en el repositorio.

> `make demo` levanta el laboratorio aislado de `docker-compose.e2e.yml` (Verdaccio, pypiserver y mock OSV) y corre la demo final: un paquete limpio se instala con `npm` y con `uv`, y un typosquat, una vulnerabilidad crítica y una versión recién publicada se bloquean. La demo termina mostrando el SBOM del lockfile de prueba y las métricas de decisiones. La salida queda en `.demo/transcript.txt` y `.demo/transcript.jsonl` (este último alimenta `scripts/render_demo_video.py`); el token del laboratorio solo aparece enmascarado. Necesita Docker: sin Docker termina con el código 2.

**Base de datos.** Con `make up`, el servicio `migrate` del `docker compose` aplica las migraciones antes de arrancar la app, y la app usa la base y Redis del propio compose. Si corres la app fuera de Docker (`make run`), aplica las migraciones a mano cada vez que llegue una nueva a `migrations/versions/`:

```bash
docker compose up -d db
uv run alembic upgrade head   # usa SUPPLY_SHIELD_DATABASE_URL del entorno o del .env, igual que la app
```

En `docker compose`, `config/` se monta en solo lectura: los cambios a `config/policy.yaml` se aplican con `POST /api/v1/admin/policy/reload`, sin reconstruir la imagen.

Todos estos comandos se ejecutan desde la carpeta `supply-shield`.

### Qué hace cada comando

**`uv sync`** lee `pyproject.toml` y `uv.lock`, crea o actualiza `.venv` con Python 3.13 e instala el proyecto. Instala las dependencias de ejecución (FastAPI, httpx, Pydantic, structlog) y las de desarrollo (pytest, ruff, mypy, bandit, pip-audit). No corre tests ni levanta el servidor. Se usa al clonar el repo y cada vez que cambia el lockfile.

**`uv run`** ejecuta un programa de ese `.venv` sin activarlo a mano. `uv run pytest` y `uv run python` usan el intérprete del proyecto.

**`uv run pytest -m "not integration" -q`** corre las pruebas de unidad. Es el mismo conjunto que `make test`, con menos texto.

- `-m "not integration"` deja fuera las pruebas marcadas como `integration`. Esa marca, definida en `pyproject.toml`, es para pruebas que hablan con un servicio externo de verdad. Las de unidad (nombres, `purl`, modelos y caché) no salen a internet.
- `-q` muestra un punto por prueba y el resumen. Si alguna falla, el error sí se imprime.
- Un código de salida distinto de cero significa que algo falló.

**`uv run pytest --cov --cov-report=term-missing -m "not integration"`** corre esas mismas pruebas de unidad y mide cuánto código de `src/supply_shield` ejecutaron, incluidas las ramas de los `if`. La tabla final lista, por archivo, el porcentaje y las líneas que ningún test tocó. El mínimo del proyecto es **80 %**: si la cobertura queda por debajo, el comando falla aunque los tests hayan pasado.

**`make cov`** corre el mismo conjunto y además escribe `coverage.xml`, igual que el job `Test` de la CI. Las pruebas de integración hablan con registros reales (p. ej. `registry.npmjs.org`), así que quedan fuera de la cobertura: se corren con `make test-integration` y, en la CI, en el job `Integration`, para que una caída del registro no bloquee el resto.

**`make check`** corre, en este orden, lo mismo que valida la CI:

1. `make lint`: ruff busca errores de estilo y `ruff format --check` comprueba el formato. No modifica archivos. Para corregirlos está `make format`.
2. `make typecheck`: mypy en modo estricto sobre `src`, `tests` y `scripts`.
3. `make security`: bandit revisa `src`, y pip-audit revisa las dependencias fijadas en `uv.lock` (con sus hashes) en busca de vulnerabilidades conocidas.
4. `make cov`: las pruebas unitarias con cobertura. El mínimo sigue siendo 80 %.

Si un paso falla, `make` se detiene.

**`make run`** levanta la API en <http://localhost:8000> con recarga al guardar. Hoy responde `/healthz`, `/readyz` y `/docs`. No evalúa paquetes.

### Probar un modelo a mano

Este comando construye la referencia de un paquete PyPI con el nombre escrito de forma irregular y muestra cómo queda normalizado:

```bash
uv run python -c "from supply_shield.core import Ecosystem, PackageRef; p = PackageRef.of(Ecosystem.PYPI, 'Django_REST.framework', '3.14.0'); print(p.name, p.purl, p.identity)"
```

`-c` ejecuta esa línea sin crear un archivo. La salida esperada es:

```text
django-rest-framework pkg:pypi/django-rest-framework@3.14.0 pypi:django-rest-framework
```

- `name` es el nombre canónico. En PyPI las mayúsculas y los separadores `-`, `_` y `.` no distinguen paquetes.
- `purl` es la URL del paquete: ecosistema, nombre y versión.
- `identity` es el ecosistema y el nombre, sin versión. La caché la usa para invalidar todas las versiones de un mismo paquete.

No levanta la API ni consulta OSV.

## Estructura de carpetas

```text
supply-shield/
├── src/supply_shield/
│   ├── main.py          # factory create_app() de FastAPI
│   ├── config.py        # Settings (variables SUPPLY_SHIELD_*)
│   ├── logging.py       # configuración de structlog
│   ├── api/             # endpoints propios del servicio (salud, auth y admin/)
│   ├── db/              # PostgreSQL: modelos, sesión y repositorio de la API de admin
│   ├── core/            # modelos compartidos: paquete, hallazgo y decisión
│   ├── cache/           # caché en memoria (LRU y tiempo de vida)
│   ├── proxy/           # adaptadores de registro: npm/ y pypi/ (espejo del índice simple)
│   ├── analyzers/       # vulnerabilities/ (OSV) y typosquatting/
│   ├── policy/          # motor de políticas de bloqueo
│   └── sbom/            # generación de SBOM CycloneDX
├── tests/
│   ├── unit/            # pruebas rápidas, sin red
│   └── integration/     # pruebas con marker "integration"
├── scripts/             # utilidades: fetch_popular.py, create_admin_token.py, create_project_token.py, demo.py y render_demo_video.py
├── eval/typosquatting/  # medición del detector de typosquatting: dataset etiquetado y scripts
├── bench/               # bench de latencia con Locust: proxy frente a registro directo (make bench)
├── migrations/          # migraciones de Alembic
├── data/
│   ├── popular/         # top 5 000 de npm y PyPI para typosquatting
│   └── typosquatting/   # nombres parecidos permitidos (allowlist.yaml)
├── config/            # projects.yaml (tokens) y policy.yaml (política de bloqueo)
├── docs/
│   ├── architecture.md  # diagrama de alto nivel
│   ├── clientes.md      # guía de clientes (npm, pnpm, yarn, pip, uv, poetry) y uso en CI
│   ├── policy.md        # política de bloqueo por defecto y cómo ajustarla
│   ├── admin-api.md     # API de administración: excepciones, tokens, recarga, decisiones y SBOMs
│   ├── typosquatting.md # cómo funciona el detector de typosquatting
│   ├── pypi.md          # espejo de PyPI: rutas, configuración de clientes y límites
│   ├── results/         # resultados medidos (typosquatting.md: precisión, recall y umbral)
│   └── adr/             # registros de decisiones de arquitectura
├── examples/
│   └── github-actions.yml # workflow de ejemplo con el proxy y supply-shield scan
├── .github/             # CI, CodeQL, Dependabot, plantillas y refresco semanal de data/popular
├── Dockerfile
├── docker-compose.yml
├── Makefile
└── pyproject.toml       # dependencias y configuración de herramientas
```

## Configuración

Toda la configuración se lee de variables de entorno con prefijo `SUPPLY_SHIELD_` (o de un archivo `.env` local). Consulta [.env.example](.env.example) para ver la lista completa.

### Caché de artefactos

Tres variables controlan la caché de artefactos:

| Variable | Valor en compose | Significado |
| --- | --- | --- |
| `SUPPLY_SHIELD_ARTIFACT_CACHE_ENABLED` | `"true"` | Activa la caché de contenido dirigida en disco (streaming, verificación de hash antes de servir, tope de bytes sin evicción). |
| `SUPPLY_SHIELD_ARTIFACTS_DIR` | `/var/lib/supply-shield/artifacts` | Directorio donde se guardan los artefactos en caché. Es escribible por el usuario `app` no root. |
| `SUPPLY_SHIELD_CACHE_BACKEND` | (no definido) | Se deja sin definir: el entorno de producción requiere `rediss://` con contraseña, así que la caché de decisión permanece en memoria salvo que se configure explícitamente. |

## Documentación

- [CONTRIBUTING.md](CONTRIBUTING.md): flujo de trabajo, convenciones de commits y Definition of Done.
- [docs/architecture.md](docs/architecture.md): arquitectura de alto nivel.
- [docs/clientes.md](docs/clientes.md): guía para configurar `npm`, `pnpm`, `yarn`, `pip`, `uv` y `poetry` contra el proxy y correr `supply-shield scan` en CI (ver también [examples/github-actions.yml](examples/github-actions.yml)).
- [docs/policy.md](docs/policy.md): política de bloqueo, valores por defecto y excepciones.
- [docs/observability.md](docs/observability.md): id de petición, `/metrics` y el log de auditoría.
- [docs/admin-api.md](docs/admin-api.md): API de administración (token, excepciones, tokens de proyecto, recarga de la política, decisiones y SBOMs).
- [docs/typosquatting.md](docs/typosquatting.md): técnicas, puntaje y lista de permitidos del detector de typosquatting.
- [docs/pypi.md](docs/pypi.md): espejo de PyPI: rutas, configuración de `pip`/`uv` y límites.
- [bench/README.md](bench/README.md): cómo correr el bench de latencia y leer `docs/results/latencia.md`.
- [docs/results/typosquatting.md](docs/results/typosquatting.md): medición del detector de typosquatting con ataques reales (precisión, recall, falsos positivos y umbral).
- [docs/adr/](docs/adr/): registros de decisiones de arquitectura (ADR).
- [SECURITY.md](SECURITY.md): cómo reportar vulnerabilidades.
- [AGENTS.md](AGENTS.md): guía para asistentes de código.

### Decisiones de arquitectura

Un ADR es un Markdown corto que guarda **por qué** se tomó una decisión de diseño: el problema, la opción elegida, las alternativas descartadas y las consecuencias. Vive junto al código, se escribe en español y entra por pull request. Uno aceptado no se reescribe; si la decisión cambia, se crea otro archivo y el anterior pasa a reemplazado. La plantilla está en [docs/adr/template.md](docs/adr/template.md).

| ADR | Decisión |
| --- | --- |
| [0001](docs/adr/0001-record-architecture-decisions.md) | Las decisiones importantes se registran así. |
| [0002](docs/adr/0002-registry-mirror-instead-of-mitm-proxy.md) | Supply-Shield es un espejo de registro, no un proxy que intercepte HTTPS. |
| [0003](docs/adr/0003-osv-severity-and-unknown.md) | Las vulnerabilidades salen de OSV.dev. La severidad usa CVSS v3, luego v4, luego GHSA, y si no hay dato usable queda `UNKNOWN`. Un aviso `MAL-` es siempre crítico. |
| [0007](docs/adr/0007-policy-engine.md) | La política se escribe en YAML validado con Pydantic y se aplica con una función pura. Las excepciones exigen justificación, autor y vencimiento. |
| [0008](docs/adr/0008-typosquatting-detector.md) | El typosquatting se detecta con un puntaje combinado (Damerau-Levenshtein exacto, Jaro-Winkler, separadores, letras parecidas, afijos y `@scope`) contra los paquetes populares, que nunca se marcan. |
| [0009](docs/adr/0009-admin-api.md) | La API de administración usa un token propio (hash pbkdf2, solo Bearer). Las excepciones se guardan en la base, se revocan sin borrarse y se aplican en la petición siguiente; la política se recarga sin reiniciar y un archivo inválido no reemplaza a la vigente. |
| [0010](docs/adr/0010-project-tokens-admin-api.md) | Los tokens de proyecto se crean y revocan desde la API de administración con el formato `ssp_<key_id>_<secreto>`: el `key_id` público permite buscarlos sin probar todos los hashes. Se muestran una sola vez y revocar no borra. La autenticación del proxy todavía no los lee. |
| [0011](docs/adr/0011-popular-list-newcomer-quarantine.md) | Un nombre nuevo que imita a un paquete popular no entra a la lista popular hasta que se aprueba en la lista de permitidos. |
| [0012](docs/adr/0012-typosquatting-threshold-measured.md) | El typosquatting sigue bloqueando desde 0,85: medido con 503 typosquats reales de OpenSSF y ~41 000 paquetes legítimos, el F1 es plano entre 0,83 y 0,95, y 0,85 es el que más ataques bloquea dentro de ese rango. |
| [0015](docs/adr/0015-pypi-simple-proxy.md) | El espejo de PyPI vive bajo `/pypi/`, sirve el índice simple (PEP 503/691) con PEP 658 y *yanked*, reescribe las URLs a `/pypi/packages/sha256/<hash>/…` conservando `#sha256=`, y verifica SHA-256 al reenviar. Exige token de proyecto; el bloqueo llega con D1-3. |
| [0016](docs/adr/0016-request-ids-metrics-and-audit-log.md) | Cada petición lleva un id, `/metrics` expone latencia y decisiones, y cada decisión deja un log de auditoría sin tokens. |
| [0018](docs/adr/0018-latency-benchmark-locust-real-registries.md) | La latencia se mide con Locust contra los registros reales y el stack de compose. Los fallos van en otra fila, la caché fría solo cuenta la primera instalación de cada usuario y el informe declara la resolución de Locust. |

## Licencia

[MIT](LICENSE)
