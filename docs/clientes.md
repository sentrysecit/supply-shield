# Guía de clientes y uso en CI

Supply-Shield funciona como **registry mirror** para npm y PyPI ([ADR 0002](adr/0002-registry-mirror-instead-of-mitm-proxy.md)): en lugar de interceptar HTTPS, cada gestor apunta su registro al proxy. Los artefactos aprobados se reenvían **sin modificar sus bytes**, así que las comprobaciones de integridad (`package-lock.json`, `pnpm-lock.yaml`, `pip --require-hashes`, `uv.lock`, `poetry.lock`) siguen coincidiendo con el registro oficial.

Esta guía explica cómo configurar **`npm`**, **`pnpm`**, **`yarn`**, **`pip`**, **`uv`** y **`poetry`**, cómo ejecutar **`supply-shield scan`** en local o en CI y cómo comprobar que todo funciona desde cero.

## Resumen de rutas y autenticación

Cada ecosistema vive bajo su propio prefijo ([ADR 0013](adr/0013-proxy-routes-with-per-ecosystem-prefix.md)). Todas las rutas del proxy exigen un **token de proyecto** ([ADR 0006](adr/0006-project-auth-tokens.md)), aceptado tanto por `Authorization: Bearer <token>` como por `Authorization: Basic <base64>` (el proxy toma la contraseña tras `:` como token).

| Gestor | Ecosistema | URL base en el cliente | Mecanismo de autenticación |
| --- | --- | --- | --- |
| `npm` | npm | `https://<proxy>/npm/` | Bearer (`_authToken` en `.npmrc`) |
| `pnpm` | npm | `https://<proxy>/npm/` | Bearer (`_authToken` en `.npmrc`) |
| `yarn` (v2–v4 / v1) | npm | `https://<proxy>/npm` (`.yarnrc.yml`) o `/npm/` (v1) | Bearer (`npmAuthToken` o `_authToken`) |
| `pip` | PyPI | `https://<proxy>/pypi/simple` | Basic (`<proyecto>:<token>` o `.netrc`) |
| `uv` | PyPI | `https://<proxy>/pypi/simple` | Basic (URL o `UV_INDEX_<NOMBRE>_*`) |
| `poetry` | PyPI | `https://<proxy>/pypi/simple/` | Basic (`http-basic.<fuente>`) |

> **Importante sobre `SUPPLY_SHIELD_PROXY_BASE_URL`:** en el servidor, `SUPPLY_SHIELD_PROXY_BASE_URL` debe configurarse **sin prefijo de ecosistema** (por ejemplo `https://proxy.example.com` o `http://127.0.0.1:8000` en local) y debe coincidir exactamente con la dirección desde la que llegan los clientes. Si no coincide, los clientes npm no enviarán el token al descargar los tarballs reescritos.

## Requisitos previos

### 1. Generar un token de proyecto

Desde el repositorio de Supply-Shield, genera un token para tu proyecto (por ejemplo `frontend` o `backend`):

```bash
uv run python scripts/create_project_token.py frontend
```

El comando imprime el token una sola vez y el bloque YAML con su hash `pbkdf2_sha256`. Pega ese bloque bajo `projects:` en [`config/projects.yaml`](../config/projects.yaml) y reinicia el servicio (o levántalo con `docker compose up -d --build`).

> **Nunca guardes el token en texto plano dentro del repositorio.** En desarrollo local expórtalo como variable de entorno (`SUPPLY_SHIELD_TOKEN`) o en archivos de credenciales fuera de Git (`~/.npmrc`, `~/.netrc`); en CI guárdalo como secreto (`secrets.SUPPLY_SHIELD_TOKEN`).

### 2. Comprobar que el proxy responde y valida el token

Sustituye `PROXY_URL` y `SUPPLY_SHIELD_TOKEN` por los valores de tu entorno:

```bash
export PROXY_URL="http://127.0.0.1:8000"
export SUPPLY_SHIELD_TOKEN="<tu-token-de-proyecto>"

# Salud del servicio (esperado: 200)
curl -sf "$PROXY_URL/healthz"

# Sin token el proxy rechaza la petición (esperado: 401)
curl -s -o /dev/null -w "%{http_code}\n" "$PROXY_URL/npm/ms"

# Con token sirve la metadata (esperado: 200)
curl -s -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer $SUPPLY_SHIELD_TOKEN" \
  "$PROXY_URL/npm/ms"
```

---

## Clientes JavaScript / Node.js

### `npm`

Crea un archivo `.npmrc` en la raíz del proyecto (o en `~/.npmrc` para aplicarlo a todos tus proyectos). Conserva la barra final `/npm/` y usa una variable de entorno para no exponer el secreto:

```ini
# .npmrc
registry=https://proxy.example.com/npm/
//proxy.example.com/npm/:_authToken=${SUPPLY_SHIELD_TOKEN}
always-auth=true
```

Si pruebas contra un proxy local en `http://127.0.0.1:8000`, la ruta del token debe incluir el puerto:

```ini
registry=http://127.0.0.1:8000/npm/
//127.0.0.1:8000/npm/:_authToken=${SUPPLY_SHIELD_TOKEN}
always-auth=true
```

Luego exporta el token e instala con normalidad:

```bash
export SUPPLY_SHIELD_TOKEN="<tu-token-de-proyecto>"
npm ci
```

> **Nota sobre `package-lock.json` existentes:** si el lockfile ya tenía URLs `resolved` apuntando a `https://registry.npmjs.org/...`, `npm ci` puede seguir descargando desde ese host si no se reescriben o regeneran. Al adoptar Supply-Shield en un repositorio existente, regenera el lockfile con `npm install --package-lock-only` apuntando al proxy (o reemplaza `https://registry.npmjs.org/` por la URL de tu proxy `/npm/`).

### `pnpm`

`pnpm` lee exactamente el mismo `.npmrc` que `npm` (incluyendo `registry`, `_authToken=${SUPPLY_SHIELD_TOKEN}` y `always-auth=true`):

```bash
export SUPPLY_SHIELD_TOKEN="<tu-token-de-proyecto>"
pnpm install --frozen-lockfile
```

Para instalar un paquete nuevo pasando por el proxy:

```bash
pnpm add express
```

### `yarn`

La configuración depende de la versión de Yarn que use el repositorio.

#### Yarn Berry (v2, v3 y v4)

Configura `.yarnrc.yml` en la raíz del proyecto:

```yaml
# .yarnrc.yml
npmRegistryServer: "https://proxy.example.com/npm"
npmAlwaysAuth: true
npmAuthToken: "${SUPPLY_SHIELD_TOKEN}"
```

Si estás probando en local sobre HTTP sin TLS (`http://127.0.0.1:8000/npm`), Yarn Berry bloquea HTTP salvo que autorices el host explícitamente:

```yaml
# Solo para pruebas locales en HTTP; no usar en producción.
npmRegistryServer: "http://127.0.0.1:8000/npm"
npmAlwaysAuth: true
npmAuthToken: "${SUPPLY_SHIELD_TOKEN}"
unsafeHttpWhitelist:
  - "127.0.0.1"
  - "localhost"
```

Ejecuta:

```bash
export SUPPLY_SHIELD_TOKEN="<tu-token-de-proyecto>"
yarn install --immutable
```

#### Yarn Classic (v1)

Yarn v1 lee las credenciales desde `.npmrc` y el registro desde `.npmrc` o `.yarnrc`:

```ini
# .npmrc
registry=https://proxy.example.com/npm/
//proxy.example.com/npm/:_authToken=${SUPPLY_SHIELD_TOKEN}
always-auth=true
```

```text
# .yarnrc (opcional si ya está en .npmrc)
registry "https://proxy.example.com/npm/"
```

```bash
export SUPPLY_SHIELD_TOKEN="<tu-token-de-proyecto>"
yarn install --frozen-lockfile
```

---

## Clientes Python

Supply-Shield expone el espejo de PyPI bajo `/pypi/simple` ([docs/pypi.md](pypi.md)). En autenticación Basic el nombre de usuario puede ser el nombre de tu proyecto (o `token`); Supply-Shield valida la contraseña como token de proyecto.

### `pip`

#### Con variables de entorno (recomendado en CI y sesiones puntuales)

```bash
export PIP_INDEX_URL="https://backend:${SUPPLY_SHIELD_TOKEN}@proxy.example.com/pypi/simple"
pip install -r requirements.txt
```

Para validar integridad con hashes fijados (no hace falta modificar `requirements.txt`, el proxy conserva `#sha256=`):

```bash
pip install --require-hashes -r requirements.txt
```

#### Con archivo `pip.conf` y `~/.netrc` (recomendado en desarrollo local)

Para no escribir el token dentro de `pip.conf`, pon solo la URL en `pip.conf` (`~/.config/pip/pip.conf` en Linux/macOS o `%APPDATA%\pip\pip.ini` en Windows):

```ini
[global]
index-url = https://proxy.example.com/pypi/simple
```

Y las credenciales en `~/.netrc` (permisos `600`):

```text
machine proxy.example.com
login backend
password <tu-token-de-proyecto>
```

> **Solo en desarrollo local sobre HTTP:** si el proxy corre en `http://127.0.0.1:8000`, añade `trusted-host = 127.0.0.1` en `pip.conf` o exporta `PIP_TRUSTED_HOST=127.0.0.1`.

### `uv`

#### Con variables de entorno (CI o uso puntual)

Para `uv sync` y `uv lock` usa `UV_DEFAULT_INDEX`; para `uv pip install` funciona tanto `UV_DEFAULT_INDEX` como `UV_INDEX_URL`:

```bash
export UV_DEFAULT_INDEX="https://backend:${SUPPLY_SHIELD_TOKEN}@proxy.example.com/pypi/simple"
uv sync --locked
```

O con `uv pip`:

```bash
UV_INDEX_URL="https://backend:${SUPPLY_SHIELD_TOKEN}@proxy.example.com/pypi/simple" \
  uv pip install requests
```

#### Declarativo en `pyproject.toml` (sin secretos en el archivo)

Declara el índice nombrado en `pyproject.toml`:

```toml
[[tool.uv.index]]
name = "supply-shield"
url = "https://proxy.example.com/pypi/simple"
default = true
```

Y pasa las credenciales por variables de entorno (sin escribir el token en `pyproject.toml`):

```bash
export UV_INDEX_SUPPLY_SHIELD_USERNAME="backend"
export UV_INDEX_SUPPLY_SHIELD_PASSWORD="<tu-token-de-proyecto>"
uv sync --locked
```

> **Migración de un `uv.lock` existente:** `uv.lock` guarda la fuente del índice y las URLs de descarga de wheels/sdists (por defecto `https://pypi.org/simple` y `files.pythonhosted.org`). Si cambias `UV_DEFAULT_INDEX` al proxy sin actualizar el lockfile, `uv sync --locked` fallará indicando que el lockfile está desactualizado (*"lockfile needs to be updated"*) o descargará los artefactos directamente desde `files.pythonhosted.org`, saltándose el proxy. Al adoptar Supply-Shield en un repositorio existente, regenera primero el lockfile contra el proxy y haz commit del `uv.lock` actualizado:
>
> ```bash
> export UV_DEFAULT_INDEX="https://backend:${SUPPLY_SHIELD_TOKEN}@proxy.example.com/pypi/simple"
> uv lock
> ```

### `poetry`

Registra Supply-Shield como fuente primaria en `pyproject.toml` (para que no consulte PyPI directo por defecto):

```bash
poetry source add --priority=primary supply-shield https://proxy.example.com/pypi/simple/
```

Eso genera en `pyproject.toml`:

```toml
[[tool.poetry.source]]
name = "supply-shield"
url = "https://proxy.example.com/pypi/simple/"
priority = "primary"
```

Configura las credenciales según el entorno:

- **En desarrollo local** (se guardan en el almacén de credenciales de Poetry, fuera del repo):

  ```bash
  poetry config http-basic.supply-shield backend "$SUPPLY_SHIELD_TOKEN"
  poetry install
  ```

- **En CI** (sin escribir archivos de configuración en disco):

  ```bash
  export POETRY_HTTP_BASIC_SUPPLY_SHIELD_USERNAME="backend"
  export POETRY_HTTP_BASIC_SUPPLY_SHIELD_PASSWORD="$SUPPLY_SHIELD_TOKEN"
  poetry install --no-interaction
  ```

> **Migración de un `poetry.lock` existente:** tras añadir la fuente `primary` de Supply-Shield en `pyproject.toml` en un repositorio que ya tenía `poetry.lock` generado contra PyPI, ejecuta `poetry lock` (con las credenciales configuradas) y haz commit del lockfile actualizado para que Poetry resuelva e instale todos los paquetes a través del proxy.

---

## Escaneo de lockfiles (`supply-shield scan` y API)

Además de proteger cada instalación en tiempo real a través del proxy, Supply-Shield permite escanear un lockfile completo para generar su SBOM (CycloneDX 1.6) y fallar el pipeline si alguna dependencia viola la política ([ADR 0011](adr/0011-scan-lockfiles-api-and-cli.md)).

### Formatos soportados

- `package-lock.json` (v2 y v3)
- `pnpm-lock.yaml`
- `requirements.txt`
- `poetry.lock`
- `uv.lock`

> **Nota sobre `yarn.lock`:** el parser de `supply-shield scan` no soporta `yarn.lock` todavía. Los proyectos con Yarn quedan protegidos al instalar a través del proxy (`npmRegistryServer` / `.npmrc`).

### En CI: vía API HTTP `POST /api/v1/scan` (recomendado)

En pipelines de repositorios consumidores, el camino recomendado es enviar el lockfile al endpoint `POST /api/v1/scan` del servidor Supply-Shield:

```bash
curl -sfS \
  -X POST "$PROXY_URL/api/v1/scan?filename=uv.lock" \
  -H "Authorization: Bearer $SUPPLY_SHIELD_TOKEN" \
  -H "X-Build-Id: ${GITHUB_RUN_ID:-local}" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @uv.lock \
  -o supply-shield-report.json
jq -e '.blocked == false' supply-shield-report.json
```

Usar la API HTTP garantiza que el escaneo en CI refleje exactamente lo que decide el proxy:

- Aplica el mismo `config/policy.yaml` del servidor (incluidas las reglas por proyecto).
- Ejecuta todos los analizadores configurados, incluido el detector de typosquatting con las listas reales (`data/popular` y `allowlist.yaml`).
- Respeta las excepciones temporales aprobadas en la base de datos de administración.
- Persiste el SBOM CycloneDX y las decisiones asociadas al `X-Build-Id`.

La respuesta JSON incluye `sbom`, `results`, `blocked` (`true`/`false`) y `stored`. Con `jq -e '.blocked == false'` el job falla si algún paquete queda bloqueado.

### Alternativa local con el CLI (`supply-shield scan`)

```bash
supply-shield scan package-lock.json --project frontend
```

Para consumir la salida en JSON o guardar el SBOM como artefacto, usa `--format json`:

```bash
supply-shield scan uv.lock --project backend --format json > supply-shield-report.json
```

Códigos de salida de `supply-shield scan`:

| Código | Significado |
| --- | --- |
| `0` | Ningún paquete quedó bloqueado (`allow` o `warn`). |
| `1` | Al menos un paquete fue bloqueado por la política (falla el paso de CI). |
| `2` | El archivo no existe, el formato no es válido o falló el parseo del lockfile. |

> **Limitaciones del CLI fuera del repositorio de Supply-Shield:** `supply-shield scan` busca por defecto `config/policy.yaml`, `data/popular` y `data/typosquatting/allowlist.yaml` en el directorio de trabajo actual. Si se ejecuta en un repositorio consumidor sin esos archivos:
>
> - Cae a la política de fábrica `Policy()` (ignora personalizaciones y reglas por proyecto de tu servidor).
> - Desactiva el detector de typosquatting al no encontrar las listas de paquetes populares.
> - Sin acceso a `SUPPLY_SHIELD_DATABASE_URL`, omite las excepciones aprobadas (tras un timeout de 5 s), por lo que puede bloquear paquetes que el proxy sí permite.
>
> Si decides usar el CLI en lugar de `POST /api/v1/scan`, apunta explícitamente a los mismos archivos y base de datos del servidor mediante `SUPPLY_SHIELD_POLICY_FILE`, `SUPPLY_SHIELD_POPULAR_PACKAGES_DIR`, `SUPPLY_SHIELD_TYPOSQUATTING_ALLOWLIST_FILE` y `SUPPLY_SHIELD_DATABASE_URL`.

---

## Ejemplo listo para GitHub Actions

El archivo [`examples/github-actions.yml`](../examples/github-actions.yml) contiene un workflow completo de referencia listo para copiar a `.github/workflows/supply-shield.yml` en un repositorio consumidor. Incluye:

- Un job de **Node.js** que configura `.npmrc` contra el proxy, ejecuta `npm ci` (con alternativa comentada para `pnpm`) y escanea `package-lock.json` mediante `POST /api/v1/scan` (con alternativa comentada para el CLI).
- Un job de **Python** que configura `uv` contra el proxy (con alternativa comentada para `pip`), ejecuta `uv sync --locked --no-cache` (requiere haber regenerado `uv.lock` contra el proxy) y escanea `uv.lock` mediante `POST /api/v1/scan` (con alternativa comentada para el CLI).
- Subida del reporte/SBOM JSON como artefacto de GitHub Actions y registro del `X-Build-Id` con `${GITHUB_RUN_ID}`.

### Secretos y variables que debes definir en tu repositorio de GitHub

| Tipo | Nombre | Ejemplo |
| --- | --- | --- |
| Repository variable | `SUPPLY_SHIELD_URL` | `https://proxy.example.com` (sin `/npm` ni `/pypi`) |
| Repository variable | `SUPPLY_SHIELD_PROJECT` | `frontend` o `backend` |
| Repository secret | `SUPPLY_SHIELD_TOKEN` | Token generado con `scripts/create_project_token.py` |

---

## Cómo leer bloqueos, advertencias y pedir excepciones

- Todas las respuestas del proxy incluyen el encabezado `X-Supply-Shield-Decision` con el valor más estricto aplicado (`allow`, `warn` o `block`).
- **Instalación con rango de versiones:** las versiones bloqueadas desaparecen del packument/índice, así que `npm`, `pnpm`, `yarn`, `pip`, `uv` y `poetry` seleccionan automáticamente la versión segura más reciente que cumpla el rango.
- **Versión bloqueada fijada o descarga directa:** el proxy responde **403** en texto plano indicando la regla, el aviso y cómo pedir una excepción:

```text
Supply-Shield bloqueó pkg:npm/lodash@4.17.20.
Regla: vulnerability
Aviso: GHSA-35jh-r3h4-6jhm
Motivo: [vulnerability] critical (block): ...
Para dejarlo pasar, pide una excepción en POST /api/v1/admin/exceptions (con autor, justificación y vencimiento).
```

- En modo `warn`, el paquete se instala y la advertencia queda en el log de auditoría y en `/metrics`. Consulta [docs/policy.md](policy.md) para ajustar umbrales por proyecto y [docs/admin-api.md](admin-api.md) para gestionar excepciones temporales.

---

## Verificación paso a paso desde cero (local)

Si quieres probar la guía completa en tu máquina antes de apuntar un proyecto real:

1. **Levanta Supply-Shield en local:**

   ```bash
   cp .env.example .env
   uv run python scripts/create_project_token.py demo
   ```

   Copia el bloque `demo` en `config/projects.yaml`, guarda el token en `SUPPLY_SHIELD_TOKEN` y levanta el servicio:

   ```bash
   docker compose up -d --build
   curl -sf http://127.0.0.1:8000/healthz
   ```

2. **Prueba un paquete limpio con `npm`:**

   ```bash
   mkdir -p /tmp/ss-npm-test && cd /tmp/ss-npm-test
   npm init -y
   cat <<'EOF' > .npmrc
   registry=http://127.0.0.1:8000/npm/
   //127.0.0.1:8000/npm/:_authToken=${SUPPLY_SHIELD_TOKEN}
   always-auth=true
   EOF
   SUPPLY_SHIELD_TOKEN="<tu-token>" npm install ms --prefer-online --cache ./.npm-cache
   ```

3. **Prueba un paquete limpio con `pip` o `uv`:**

   ```bash
   mkdir -p /tmp/ss-py-test && cd /tmp/ss-py-test
   UV_INDEX_URL="http://demo:${SUPPLY_SHIELD_TOKEN}@127.0.0.1:8000/pypi/simple" \
     uv pip install --no-cache --target ./site-packages click
   ```

4. **Prueba el escaneo de un lockfile:**

   Vía API HTTP del proxy (recomendado en repositorios consumidores):

   ```bash
   curl -sfS \
     -X POST "http://127.0.0.1:8000/api/v1/scan?filename=package-lock.json" \
     -H "Authorization: Bearer ${SUPPLY_SHIELD_TOKEN}" \
     -H "X-Build-Id: local-smoke" \
     -H "Content-Type: application/octet-stream" \
     --data-binary @/tmp/ss-npm-test/package-lock.json | jq '{blocked, stored, count: (.results | length)}'
   ```

   O desde el repositorio de Supply-Shield (donde existen `config/policy.yaml` y `data/`):

   ```bash
   uv run supply-shield scan /tmp/ss-npm-test/package-lock.json --project demo
   ```

---

## Solución de problemas comunes

| Síntoma | Causa probable | Cómo resolverlo |
| --- | --- | --- |
| `401 Unauthorized` al descargar tarballs en `npm`/`pnpm` | La ruta en `//<host>/npm/:_authToken` no coincide con `SUPPLY_SHIELD_PROXY_BASE_URL` o falta `always-auth=true`. | Verifica que `registry=` y `SUPPLY_SHIELD_PROXY_BASE_URL` usen el mismo host y puerto, y añade `always-auth=true` en `.npmrc`. |
| `npm` o `pip` instalan una versión que debería estar bloqueada | Están leyendo su caché local o `package-lock.json` apunta todavía a `registry.npmjs.org`. | Prueba con `--prefer-online` / `--no-cache-dir` y verifica que las URLs `resolved` del lockfile pasen por el proxy. |
| `uv sync --locked` falla (*"lockfile needs to be updated"*) o `uv`/`poetry` descargan directo desde `files.pythonhosted.org` | `uv.lock` o `poetry.lock` se generó previamente contra `pypi.org` y guarda esa fuente/URLs. | Regenera el lockfile contra el proxy (`uv lock` con `UV_DEFAULT_INDEX` apuntando al proxy, o `poetry lock` con la fuente `primary`) y haz commit del archivo actualizado. |
| `supply-shield scan` en CI no coincide con el proxy (no detecta typosquatting, ignora reglas por proyecto o bloquea excepciones aprobadas) | El CLI corrió en el repo consumidor sin `config/policy.yaml`, `data/popular`, `allowlist.yaml` ni acceso a `SUPPLY_SHIELD_DATABASE_URL`. | Usa `POST /api/v1/scan` en CI (camino por defecto en `examples/github-actions.yml`) o configura las variables `SUPPLY_SHIELD_POLICY_FILE`, `SUPPLY_SHIELD_POPULAR_PACKAGES_DIR`, `SUPPLY_SHIELD_TYPOSQUATTING_ALLOWLIST_FILE` y `SUPPLY_SHIELD_DATABASE_URL`. |
| Yarn Berry rechaza `http://127.0.0.1:8000/npm` | Yarn v2+ bloquea registros HTTP por defecto. | Usa HTTPS en entornos compartidos o añade `127.0.0.1` a `unsafeHttpWhitelist` en `.yarnrc.yml` solo para local. |
| `pip` avisa que el host no es confiable (`--trusted-host`) | El proxy local corre por HTTP en lugar de HTTPS. | En local añade `PIP_TRUSTED_HOST=127.0.0.1`; en producción sirve Supply-Shield detrás de TLS (`https://`). |
| `supply-shield scan` devuelve código `2` | Formato de lockfile no soportado (p. ej. `yarn.lock`) o archivo dañado. | Comprueba que el nombre coincide con uno de los 5 lockfiles soportados y que el archivo es válido. |
