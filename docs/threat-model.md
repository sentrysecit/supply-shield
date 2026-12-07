# Modelo de amenazas del proxy (STRIDE)

- **Tarea:** D1-4 · Protección del proxy. **ADR:** [0017](adr/0017-proxy-protection-limits-and-rate-limit.md).
- **Uso:** guía del pentest D5-8. Cada amenaza enlaza el código que la mitiga y el test que lo prueba (`Sxx` es el id de escenario del test que se nombra en la columna Test). Un bypass encontrado se añade aquí como fila nueva, con su test.
Revisado por Dev 5 (Daniel Leiton) el 2026-12-04; los hallazgos del pentest (D5-8) se registrarán en [docs/pentest.md](pentest.md)

## Activos

| Activo | Por qué importa |
| ------ | --------------- |
| Integridad de los artefactos servidos | Es la promesa del firewall: lo que recibe el cliente es lo que publicó el registro, o nada (ADR 0002). |
| Decisión de bloqueo | Si se esquiva, un paquete malicioso llega al build. |
| Tokens de proyecto y de admin | Dan acceso al proxy y a la política. |
| Red interna (metadata de la nube, Redis, Postgres) | El proxy está dentro; un SSRF lo convierte en pivote. |
| Disponibilidad del proxy y cuota de OSV | Todos los equipos instalan a través de él. |
| Logs y métricas | Auditoría; no deben filtrar secretos ni aceptar líneas falsas. |

## Actores

- **Cliente legítimo** (`npm`, `pip`, `uv`, CI) con token de proyecto.
- **Cliente malicioso o comprometido** con un token válido (insider, CI filtrado).
- **Atacante anónimo** con acceso de red al proxy, sin token.
- **Upstream hostil**: un registro, un mirror o un paquete publicado con metadata manipulada.
- **Operador/admin** con el token de la API de administración.

## Diagrama de flujo de datos y fronteras de confianza

```mermaid
flowchart LR
    C[Cliente npm/pip/CI] -- "TB1: HTTP + token de proyecto" --> P
    A[Admin] -- "TB5: HTTP + token admin" --> P
    subgraph P[Supply-Shield]
        direction TB
        SH[SecurityHeaders] --> RID[RequestId] --> LIM[RequestLimits] --> R[Rutas npm / PyPI / scan / admin]
        R --> AUTH[Auth + rate limit] --> VAL[validation.py] --> UP[Cliente upstream con allowlist]
    end
    UP -- "TB2: HTTPS, solo hosts permitidos, sin redirects" --> U[(registry.npmjs.org / pypi.org / files.pythonhosted.org)]
    R -- "TB3: HTTPS" --> O[(api.osv.dev)]
    P -- "TB4: red interna" --> D[(Postgres / Redis)]
```

| Frontera | Qué cruza | Controles |
| -------- | --------- | --------- |
| TB1 cliente → proxy | Ruta, cabeceras, cuerpo, token | Encabezados de seguridad, límites de tamaño/tiempo, auth, rate limit, validación por lista blanca |
| TB2 proxy → upstream | URL construida por el proxy; respuesta no confiable | Allowlist de hosts y puerto por defecto, sin redirects, tope de bytes, timeouts, duración máxima de descarga, verificación de hash |
| TB3 proxy → OSV | Nombre y versión ya validados | URL fija configurada, timeouts, concurrencia acotada |
| TB4 proxy → Postgres/Redis | Hashes de tokens, excepciones, contadores | Credenciales por configuración, claves sin token; en producción el Redis del rate limit exige `rediss://` con contraseña (`config.py`) |
| TB5 admin → proxy | Cambios de política y tokens | Token admin con hash pbkdf2 (ADR 0009/0010), separado del de proyecto |

## Amenazas

Estado: **M** = mitigada y probada, **A** = riesgo aceptado (ver abajo).

| ID | STRIDE | Vector | Impacto | Mitigación | Código | Test | Estado |
| -- | ------ | ------ | ------- | ---------- | ------ | ---- | ------ |
| T01 | S | Petición sin token o con token inválido | Uso anónimo del proxy | Token de proyecto obligatorio en todas las rutas del proxy; 401 antes de cualquier E/S | `api/auth.py` | `tests/unit/proxy/npm/test_routes_validation.py`, S35 | M |
| T02 | S/D | Token gigante, duplicado, en la query o con espacios; flood de tokens inválidos sin auth (un pbkdf2 por proyecto) | DoS por pbkdf2 que bloquea el event loop, ambigüedad entre capas | Tope de 4096 caracteres antes del hash; dos `Authorization` → 401; la query se ignora; pbkdf2 en un hilo con máximo 4 simultáneos (el 504 corta la espera); los tokens válidos se recuerdan por HMAC y no repiten el hash | `src/supply_shield/api/auth.py`, `src/supply_shield/api/auth.py` | `test_auth_hardening.py` (S87, `test_token_hashing_runs_outside_the_event_loop`, `test_concurrent_verifications_are_bounded`, `test_slow_token_check_times_out_without_blocking_other_routes`) | M |
| T03 | S | Token de proyecto contra la API admin | Escalada de privilegios | Tokens distintos y verificación separada | `api/admin/` | S90 `admin/test_admin_auth.py` | M |
| T04 | T | Nombre de paquete con `..`, `/`, `%`, CRLF, Unicode confundible | Alterar la URL upstream, inyectar cabeceras | Regex por ecosistema con `fullmatch`, solo ASCII, longitud acotada antes de la regex | `src/supply_shield/proxy/validation.py` | `proxy/test_validation.py` (S01-S06, S56, S57, S64, S77) | M |
| T05 | T | Ruta PyPI con `../`, `%2e%2e`, doble codificación, `\`, NUL, `//host`, `@host` | Path traversal o cambio de host en files.pythonhosted.org | Segmentos por lista blanca; el `%` restante tras la única decodificación ASGI es rechazo; convertidor que captura `\n` | `src/supply_shield/proxy/validation.py`, `proxy/pypi/router.py` | `pypi/test_pypi_hardening.py` (S10-S12, S58) | M |
| T06 | T | Filename de tarball de otro paquete (`foo` + `foo-bar-1.0.0.tgz`) o con `/`, `?`, `..`, CRLF | Servir otro artefacto bajo un nombre confiable | `<nombre>-<versión>.tgz` del paquete pedido, con versión que empieza por dígito y sin `..` | `src/supply_shield/proxy/validation.py` | `npm/test_routes_hardening.py` (S13, S62), `proxy/test_validation.py` | M |
| T07 | T | Artefacto alterado por el upstream o en tránsito | Paquete malicioso servido | Hash SHA-512/SHA-256 verificado en streaming; corte del stream si no coincide | `proxy/download.py` | `test_download.py`, S42, S43 | M |
| T08 | T | Un middleware recomprime o reescribe el artefacto | Hash del cliente no coincide / bytes alterados | Middlewares ASGI puros que solo tocan cabeceras; `Accept-Encoding: identity` al upstream | `api/security_headers.py`, `api/limits.py` | `test_security_headers.py` (S42, S43), `test_exposure.py` (S94) | M |
| T09 | T | Índice HTML hostil (`javascript:`, `data:`, `<script>`, rutas relativas) | XSS o enlaces que esquivan el proxy | Solo se reescriben URLs https de files.pythonhosted.org; el resto se quita; atributos escapados | `proxy/pypi/urls.py`, `proxy/pypi/render.py` | S70 `pypi/test_pypi_hardening.py` | M |
| T10 | T | Request smuggling: `Content-Length` duplicado o con `Transfer-Encoding` | Desincronizar proxy y reverse proxy | 400 ante longitudes ambiguas | `api/limits.py` | S79 `test_limits.py` | M |
| T11 | R | Un rechazo no deja rastro | Imposible investigar un abuso | `proxy.rejected` con `reason`, proyecto y `request_id`; métrica `supply_shield_rejected_requests_total{reason}` | `src/supply_shield/metrics.py` | S44, S45 | M |
| T12 | R | Inyección en logs (`\n`, ANSI) con el nombre recibido | Líneas de log falsas | Valor registrado con `repr` y truncado a 100 caracteres | `src/supply_shield/metrics.py` | S97 `test_exposure.py` | M |
| T13 | I | SSRF: `dist.tarball` a `169.254.169.254`, `localhost`, `user@host`, IP decimal/hex, `file:`/`gopher:` | Acceso a la red interna o a metadata de la nube | Allowlist de hosts (ADR 0005), solo http(s), sin credenciales | `src/supply_shield/proxy/upstream.py` | `proxy/test_ssrf.py` (S15-S18), S15/S16 por ruta | M |
| T14 | I | SSRF con puerto no estándar en host permitido, punto final, IDN | Hablar con otro servicio del mismo host | Solo puerto por defecto; host exacto tras normalizar mayúsculas | `proxy/upstream.py` | S65 `proxy/test_ssrf.py` | M |
| T15 | I | Redirect del upstream hacia un host interno | SSRF de segundo salto | `follow_redirects=False`; un 3xx es error | `proxy/upstream.py`, `proxy/download.py` | S66 `test_upstream_client.py`, `test_download.py` | M |
| T16 | I | Reenvío de `Authorization`, `Cookie`, `X-Forwarded-*` al upstream | Fuga de credenciales del cliente | Solo se envían `Accept` / `Accept-Encoding` | `proxy/npm/packument.py`, `proxy/download.py` | S68 | M |
| T17 | I | Cabeceras del upstream (`Set-Cookie`, `Location`, CORS, CSP) reenviadas | Fijar cookies o abrir CORS en el dominio del proxy | Las respuestas se construyen de cero | `proxy/npm/routes.py`, `proxy/pypi/router.py` | S69 | M |
| T18 | I | 500 con traza o texto de excepción; `/docs` y `/openapi.json` abiertos | Reconocimiento del servicio | 500 genérico; docs solo con `SUPPLY_SHIELD_EXPOSE_DOCS=true` | `api/request_id.py`, `main.py` | S88, S89 `test_exposure.py` | M |
| T19 | I | Contenido servido interpretado como HTML activo o cacheado por intermediarios | XSS / fuga por caché | `nosniff`, `X-Frame-Options`, CSP `default-src 'none'`, `no-store` en errores | `api/security_headers.py` | S39-S41, S88 | M |
| T20 | I | El token aparece en claves de Redis, logs o métricas | Robo de token | Clave `ratelimit:<proyecto>:<ventana>`; métricas solo con `reason` | `api/rate_limit.py`, `metrics.py` | S38, S46, S96 | M |
| T21 | D | Flood de un proyecto | Agota upstream y cuota OSV de los demás | Rate limit por proyecto, ventana fija de 60 s; 429 con `Retry-After`; los 400 también gastan cuota | `api/rate_limit.py`, `api/auth.py` | S30-S37, S80, S81, S83 | M |
| T22 | D | Cuerpo gigante (declarado o chunked) | Memoria agotada | 413 por `Content-Length` o al pasar el tope en streaming | `api/limits.py` | S21-S23 | M |
| T23 | D | Ruta lenta, cliente slowloris o cliente que deja de leer la respuesta | Conexiones (y la conexión upstream) ocupadas | Tiempo total hasta la respuesta → 504; ya empezada, cada trozo debe aceptarse en `SUPPLY_SHIELD_RESPONSE_WRITE_TIMEOUT_SECONDS` y la respuesta entera dura como mucho `SUPPLY_SHIELD_DOWNLOAD_MAX_SECONDS`; al cortar se cierra el upstream | `api/limits.py`, `src/supply_shield/proxy/download.py` | S26, S27, S29, `tests/unit/test_limits.py`, `tests/unit/proxy/test_download_deadline.py` | M |
| T24 | D | Upstream que gotea un byte cada pocos segundos | Conexión ocupada indefinidamente | `SUPPLY_SHIELD_DOWNLOAD_MAX_SECONDS` sobre la descarga entera | `proxy/download.py` | S74 `proxy/test_download_deadline.py` | M |
| T25 | D | Respuesta upstream enorme o JSON anidado sin fin | Memoria o pila agotadas, 500 | Tope de bytes; JSON inválido/anidado → 502 fijo | `proxy/upstream.py`, `proxy/npm/packument.py`, `proxy/pypi/registry.py` | S71-S73 | M |
| T26 | D | Redis del rate limit caído o que no responde (agujero negro) | Nadie puede instalar; todo da 504 | Timeout del almacén (`SUPPLY_SHIELD_RATE_LIMIT_STORE_TIMEOUT_SECONDS`, también en el socket de Redis) y después `fail_open` por defecto (warning en log); configurable a 503 | `api/rate_limit.py`, `main.py` | S36, S100, `tests/unit/test_rate_limit.py` | M |
| T27 | D | Ráfaga de 2×límite en el borde de la ventana fija | Pico breve de carga | — | — | — | A |
| T28 | D | Muchas descargas abiertas con un mismo token | Pool upstream (100) agotado | Pool global acotado, duración máxima y plazo de escritura: un cliente que deja de leer libera la conexión | `proxy/upstream.py`, `proxy/download.py`, `api/limits.py` | S78 (pentest) | A |
| T29 | D | Rutas no enrutadas (`/NPM/...`, `//npm/...`) sin limitador | Carga barata | Responden 404 sin auth ni E/S upstream | — | S84 (pentest) | A |
| T30 | E | Un cliente con token cambia la política o crea excepciones | Desactivar el bloqueo | Solo la API admin, con su propio token | `api/admin/` | S90 | M |
| T31 | T | Envenenamiento de caché (clave no normalizada) | Decisión de otro paquete servida | Fuera de alcance de D1-4 (caché de D3-x); se audita en el pentest | `cache/keys.py` | — | A |
| T32 | D | Cliente que se desconecta a mitad de un stream deja la conexión upstream abierta | Pool agotado | `verified_response` cierra el upstream en un `finally`, también si el envío falla | `src/supply_shield/proxy/download.py` | `tests/unit/proxy/test_download_deadline.py` | M |
| T33 | T | Redirección con barra final construida con el `Host` del cliente (`redirect_slashes`) | Redirección abierta sin auth | `redirect_slashes=False`; `/pypi/simple/<nombre>` sirve el índice ahí mismo (con token), sin redirigir: no existe `Location` | `main.py`, `src/supply_shield/proxy/pypi/router.py` | `tests/unit/proxy/pypi/test_pypi_router.py` | M |
| T34 | R | El cliente elige su `X-Request-Id` y puede repetir el de otra petición | Correlación de auditoría confusa | Formato acotado (ADR 0016); el id sirve para correlacionar, no como prueba | `src/supply_shield/logging.py` | — | A |
| T35 | I | `/metrics` abierto: el atacante ve si sus sondeos suman a `rejected_requests_total` | Oráculo de detección | Labels sin proyectos ni paquetes (ADR 0016) | `api/metrics.py` | — | A |
| T36 | I | Packuments e índices 200 sin `Cache-Control: private` ni `Vary: Authorization` | Caché compartida que sirve la respuesta de otro proyecto | RFC 9111: una caché compartida no reutiliza respuestas a peticiones con `Authorization` | `api/security_headers.py` | — | Supersedido por PEN-29 |
| T37 | T | Almacén de artefactos en disco: archivo manipulado en disco | Servir artefacto corrupto si el hash no se verifica al leer | Verificación de hash (SHA-256/SHA-512) en streaming al abrir; archivo corrupto se borra y se re-descarga; tope total de bytes sin desalojo (`artifacts_max_bytes`); `sha1:` nunca se cachea | `cache/artifacts.py` (`open_verified`, `ArtifactWriter`), `proxy/download.py` | `test_wired_caches.py` (W-03, W-04, W-08) | M |
| T38 | T | Caché de decisiones en Redis: atacante con acceso a Redis escribe decisión `allow` | Saltarse el bloqueo inyectando claves en Redis | Producción exige `rediss://` con contraseña (`config.py` validator); compose de desarrollo publica el puerto y mantiene el backend `memory`; claves prefijadas y con fingerprint de política | `cache/redis.py`, `cache/keys.py`, `config.py` | `test_wired_caches.py` (W-05, W-09) | M |
| T39 | T | Decisión de bloqueo no aplicada a todas las formas de versión | Bypass de decisión de bloqueo | Normalización completa de versiones antes de decidir | `proxy/enforcement.py` (`version_is_blocked`) | `PEN-10 (detalle en advisory privado)` | Abierto |
| T40 | T | Validación insuficiente del destino de un servicio de análisis | Acceso no autorizado a red interna | Validación estricta de destinos configurados | `config.py` (`_validate_osv_base_url`) | `PEN-22 (detalle en advisory privado)` | Abierto |
| T41 | T | Invalidación de decisiones al cambiar la información de vulnerabilidad | Evasión de bloqueo por caché obsoleta | Invalidación automática al actualizar avisos | `core/evaluator.py`, `cache/protocol.py`, `api/admin/security.py` | `PEN-26 (detalle en advisory privado)` | Corregido (#118, `383726e`) |
| T42 | T | Canonicalización incompleta de nombres o ámbitos internos | Evasión de bloqueo por scope interno | Canonicalización completa de nombres y scopes | `analyzers/dependency_confusion/detector.py` | `PEN-02 (detalle en advisory privado)` | Abierto |

## Riesgos aceptados

- **T27 · Ráfaga en el borde de la ventana.** Una ventana deslizante o un token bucket necesitan Lua o más estado. Con el límite por defecto, pensado para un `npm ci` grande, la ráfaga no supone riesgo (ADR 0017).
- **T28 · Pool upstream agotado por un token.** Un tope de descargas por proyecto es más código y estado; el pool global y la duración máxima acotan el daño. Objetivo explícito del pentest.
- **T29 · Rutas no enrutadas.** No hay nada que limitar: 404 sin autenticación ni E/S upstream. El reverse proxy del despliegue puede limitar por IP.
- **T31 · Envenenamiento de caché.** La caché y sus claves son de D3-x; aquí solo se documenta.
- **T34 · `X-Request-Id` del cliente.** Se acepta para correlacionar con el balanceador (ADR 0016). Quien investigue no debe tomarlo como identidad.
- **T35 · `/metrics` abierto.** Se protege en el despliegue (red interna o reverse proxy), como indica ADR 0016.

**Nota:** T36 se reclasificó como hallazgo y queda fuera de riesgos aceptados: **PEN-29 (detalle en advisory privado)**.

## Fuera de alcance

TLS y WAF (los pone el despliegue), rate limit por IP para peticiones sin token (ya se rechazan con 401 sin coste upstream), y el enforcement de la política (D1-3).
