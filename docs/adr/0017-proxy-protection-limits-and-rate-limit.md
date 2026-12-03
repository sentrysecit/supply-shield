# 0017. Protección del proxy: validación de entradas, límites, rate limit por proyecto y exposición

- **Estado**: Propuesto
- **Fecha**: 2026-12-02

## Contexto

El proxy es la única puerta entre los clientes (`npm`, `pip`, CI) y los registros públicos, así que también es un blanco. La tarea D1-4 y su plan de pruebas (`docs/stories/test-plan-D1-4.md`) mostraron huecos concretos en el código actual:

- La ruta de artefactos PyPI solo rechaza `..` literal. Rutas con doble codificación, `\`, bytes de control, segmentos `.` o una `?` codificada llegan a `files.pythonhosted.org`.
- No hay límite de tamaño ni de tiempo total por petición entrante, ni rate limit.
- Un JSON anidado o inválido del upstream produce un 500.
- Un token de 1 MB pasa por pbkdf2 una vez por proyecto.
- Un puerto no estándar en un host permitido pasa la allowlist de D1-1.
- `/docs` y `/openapi.json` están abiertos sin autenticación.
- Un upstream que gotea un byte cada pocos segundos nunca dispara el timeout de lectura, que se mide por chunk.

Ya existen y se conservan: la allowlist de hosts como frontera SSRF y el rechazo de redirecciones (ADR 0005), y el token de proyecto (ADR 0006). Cualquier control nuevo debe respetar la regla de integridad: un artefacto se sirve intacto o se rechaza, nunca se modifican sus bytes (ADR 0002).

## Decisión

1. **Validación por lista blanca antes de cualquier E/S.** `proxy/validation.py` es la única fuente de las reglas de forma:
   - nombre de paquete por ecosistema (regex con `fullmatch`, solo ASCII y longitud acotada antes de la regex);
   - ruta de artefacto PyPI: segmentos `[A-Za-z0-9_+~!-][A-Za-z0-9._+~!-]*`, sin `%` ni separadores raros;
   - filename de tarball npm, que debe pertenecer al paquete pedido (`<nombre>-<versión>.tgz`).

   El validador ve el valor que el servidor ASGI decodificó una sola vez, y nada vuelve a hacer `unquote`. Un `%` que sobreviva a esa decodificación es un rechazo. Los nombres y filenames inválidos dan 400; un proyecto PyPI inválido sigue dando 404 (PEP 503).
2. **La allowlist de hosts de D1-1 sigue siendo la frontera SSRF**, con una regla nueva: solo se acepta el puerto por defecto del esquema (80 o 443). Las mayúsculas del host se normalizan; el punto final, los IDN o punycode y los separadores raros se rechazan.
3. **Tres middlewares ASGI puros** (no `BaseHTTPMiddleware`, que rompe el streaming y la cancelación). Se registran en este orden, del más externo al más interno:
   1. **Encabezados de seguridad** en todas las respuestas, incluido el 500 no controlado: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `CSP default-src 'none'; frame-ancestors 'none'`, y `Cache-Control: no-store` en todo status ≥ 400.
   2. **`RequestIdMiddleware`**, el que ya existía (ADR 0016).
   3. **Límites de la petición:**
      - **Tamaño:** 413 si el cuerpo pasa `SUPPLY_SHIELD_MAX_REQUEST_BYTES`, declarado o en streaming. Responde 400 si `Content-Length` está duplicado, no es numérico o viene junto a `Transfer-Encoding`.
      - **Tiempo total:** `SUPPLY_SHIELD_REQUEST_TIMEOUT_SECONDS` vale hasta que empieza la respuesta. Al vencer da 504.
      - **Respuesta ya empezada:** dura como mucho `SUPPLY_SHIELD_DOWNLOAD_MAX_SECONDS`, y el cliente debe aceptar cada trozo en `SUPPLY_SHIELD_RESPONSE_WRITE_TIMEOUT_SECONDS` (30 s por defecto). Si no, el servidor corta la conexión y `verified_response` cierra la descarga upstream en un `finally`. Así un cliente que deja de leer no retiene el pool upstream.
4. **Duración máxima de una descarga upstream:** `SUPPLY_SHIELD_DOWNLOAD_MAX_SECONDS`, 3600 s por defecto. Alcanza para 4 GiB a unos 1,2 MB/s. Al vencer, el stream se corta y el cliente recibe un cuerpo incompleto que rechaza, el mismo mecanismo que un hash que no coincide.
5. **Rate limit por proyecto autenticado, con ventana fija de 60 s:**
   - Se aplica dentro de `get_request_context`, después de verificar el token y antes de la lógica de la ruta. Sin token se responde 401 sin gastar cuota. Con token, la petición cuenta aunque termine en 400, para que los rechazos no sean un flood gratis.
   - La clave es `ratelimit:<proyecto>:<índice de ventana>`. Nunca incluye el token.
   - Al pasar el límite se responde 429 con `Retry-After`, un entero entre 1 y 60.
   - Almacén: `SUPPLY_SHIELD_RATE_LIMIT_BACKEND`. Con `memory` (por defecto) el límite es por proceso; con `redis` se comparte entre réplicas. En Redis se hace `INCR` y luego `EXPIRE … NX` en cada llamada: si un proceso muere entre los dos comandos, la siguiente petición le pone TTL a la clave y ningún proyecto queda bloqueado para siempre.
   - Si el almacén falla o no responde en `SUPPLY_SHIELD_RATE_LIMIT_STORE_TIMEOUT_SECONDS` (0,25 s por defecto, también como timeout del socket de Redis), `SUPPLY_SHIELD_RATE_LIMIT_FAIL_OPEN=true` (por defecto) deja pasar la petición y registra un `warning`. Con `false` se responde 503. Sin ese timeout, un Redis que no responde dejaba todas las peticiones en 504.
6. **Tokens:** un `Authorization` duplicado, un token de más de 4096 caracteres o un token en la query se rechazan con 401 sin llegar al hash. El pbkdf2 corre en un hilo, con un máximo de 4 verificaciones simultáneas, para que un flood de tokens inválidos no bloquee el event loop. Los tokens válidos se recuerdan por su HMAC con una clave del proceso y no repiten el hash. Las redirecciones con barra final no usan el `Host` del cliente: `redirect_slashes=False`, y `/pypi/simple/<nombre>` redirige sobre `SUPPLY_SHIELD_PROXY_BASE_URL`.
7. **Exposición:** `/docs`, `/redoc` y `/openapi.json` solo se montan con `SUPPLY_SHIELD_EXPOSE_DOCS=true`. Por defecto vale `false`, también en `.env.example`; en desarrollo se activa a mano. `/metrics` sigue abierto (ADR 0016), pero sus labels no incluyen proyectos ni nombres de paquete.
8. **Contenido del upstream:** un JSON inválido, anidado sin fin o con una forma inesperada se responde con 502 y un mensaje fijo. Las cabeceras de respuesta del upstream no se reenvían, y las del cliente (`Authorization`, `Cookie`, `X-Forwarded-*`) no viajan al upstream.
9. **Observabilidad:**
   - Cada rechazo suma a `supply_shield_rejected_requests_total{reason}`. `reason` toma uno de seis valores: `invalid_name`, `path_traversal`, `ssrf`, `too_large`, `timeout` o `rate_limited`.
   - Cada rechazo emite `proxy.rejected` con el proyecto y el valor recibido, escapado y truncado.
   - Todos los límites rechazan `inf`, `nan` y valores fuera de rango al arrancar, incluidos los timeouts ya existentes del upstream, de OSV y de los analizadores.

## Alternativas consideradas

- **Lista negra de secuencias (`..`, `%2e`, `%2f`)**: es lo que había, y la doble codificación, `\` y los segmentos `.` la evadían. La lista blanca no depende de imaginar cada codificación.
- **`slowapi` para el rate limit**: añade una dependencia y limita por ruta o por IP, no por proyecto autenticado. Con un contador en el `redis` que ya se usa bastan unas decenas de líneas.
- **Ventana deslizante o token bucket**: evita la ráfaga de 2×límite en el borde de la ventana, pero necesita un script Lua o más estado. Con el límite por defecto, pensado para un `npm ci` grande, esa ráfaga no supone riesgo.
- **Redis siempre como almacén**: las pruebas y el arranque local dependerían de un Redis levantado. Con `memory` por defecto la app arranca sola, y un despliegue con varias réplicas elige `redis`.
- **Fail-closed por defecto**: una caída de Redis dejaría a todos los equipos sin instalar paquetes. Fallar abierto con log mantiene la disponibilidad, y quien prefiera cortar lo configura.
- **Cerrar `/docs` siempre**: los desarrolladores perderían la documentación interactiva que citan el README y `docs/admin-api.md`.
- **Tope de descargas concurrentes por proyecto**: es más código y estado. El pool global de conexiones upstream (100) ya acota el daño, y la duración máxima limita cuánto tiempo se ocupa una conexión.

## Consecuencias

- Las entradas inválidas se rechazan sin E/S upstream y sin coste, y cada rechazo es visible en métricas y logs.
- Un despliegue con varias réplicas debe usar `SUPPLY_SHIELD_RATE_LIMIT_BACKEND=redis`; con `memory`, el límite efectivo se multiplica por el número de procesos.
- El límite por defecto de `SUPPLY_SHIELD_RATE_LIMIT_PER_MINUTE` tiene que admitir un `npm ci` con miles de dependencias. Si se baja, hay que medirlo antes contra un lockfile real.
- Riesgos aceptados, documentados en `docs/threat-model.md` y objetivo del pentest D5-7:
  - ráfaga de 2×límite en el borde de la ventana fija;
  - agotamiento del pool por muchas descargas abiertas con un mismo token;
  - rutas no enrutadas que responden 404 sin pasar por el limitador.
- El ADR pasa a **Aceptado** cuando la implementación esté en verde con `make check` y Dev 5 haya revisado el modelo de amenazas.
