# Latencia del proxy (D1-5)

> Generado por `make bench` el 2026-12-08 21:06 UTC. Todo lo que está fuera del bloque de análisis se regenera.

## Cómo leer las tablas

- Cada percentil es la **mediana de los p50/p95/p99 de las repeticiones**, no un percentil calculado sobre todas las instalaciones juntas.
- Resolución de Locust: redondea los tiempos de 100 ms o más a decenas y los de 1000 ms o más a centenas. Diferencias menores no se distinguen del ruido.
- `n` son las instalaciones exitosas. Una fila con más de 1 % de fallos es **inválida**; una con menos de 30 instalaciones es una **muestra pequeña**.
- Caché `fría` (1 usuario) o `arranque en frío` (más usuarios): solo cuenta la primera instalación de cada usuario después de vaciar la caché.
- Sobrecosto: proxy menos direct, con la misma concurrencia.

## Entorno

| Dato | Valor |
| --- | --- |
| SO | Windows-11-10.0.26300-SP0 |
| CPU | AMD64 Family 25 Model 68 Stepping 1, AuthenticAMD (16 núcleos) |
| RAM (Docker) | 11.5 GiB |
| Python | 3.13.7 |
| Docker | Docker version 28.3.3, build 980b856 |
| Locust | locust 2.48.0 from C:\Users\Liceth Usma\Documents\.Semestre 10\semilleros\Proyectos\supply-shield\.venv\Lib\site-packages\locust (Python 3.13.7) |
| uv | uv 0.12.23 (46b84fd0b 2026-10-03 x86_64-pc-windows-msvc) |
| Commit | 3a52425+dirty |
| RTT registry.npmjs.org | 156 ms (5/5) |
| RTT pypi.org | 72 ms (5/5) |
| RTT files.pythonhosted.org | 349 ms (5/5) |

## Configuración

| Dato | Valor |
| --- | --- |
| Destino proxy | http://localhost:8000 |
| Duración por corrida | 60 s |
| Usuarios | 1, 5, 10, 25 |
| Repeticiones | 3 |
| Rate limit efectivo (peticiones/min) | 1000000 |
| TTL de la caché (s) | metadata 3600, decisiones 3600 |
| Capacidad de la caché (entradas) | 200000 |
| Lockfile npm | express@5.3.0, lodash@4.18.1, @types/node@26.6.6, react@19.3.1, chalk@6.0.1 |
| Lockfile pypi | requests@2.34.2, urllib3@2.8.0, idna@3.20, certifi@2026.10.23, typing-extensions@4.16.0 |

## npm

| Destino | Caché | Usuarios | p50 (ms) | p95 (ms) | p99 (ms) | n | % fallos | Sobrecosto p50 | Sobrecosto p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | — | 1 | 13000 | 17000 | 17000 | 16 ⚠ muestra pequeña | 0,0 % | — | — |
| proxy | fría | 1 | 45101 | 45101 | 45101 | 3 ⚠ muestra pequeña | 0,0 % | +32101 ms (+247 %) | +28101 ms (+165 %) |
| proxy | caliente | 1 | 57000 | 57000 | 57000 | 6 ⚠ muestra pequeña | 0,0 % | +44000 ms (+338 %) | +40000 ms (+235 %) |
| direct | — | 5 | 35000 | 60504 | 60504 | 30 | 0,0 % | — | — |
| proxy | arranque en frío | 5 | 114878 | 117378 | 117378 | 6 ⚠ muestra pequeña | 60,0 % ⚠ inválida: repetición 1 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 5 | 117500 | 118000 | 118000 | 6 ⚠ muestra pequeña | 70,0 % ⚠ inválida: repetición 1 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |
| direct | — | 10 | 70000 | 98000 | 98000 | 37 | 0,0 % | — | — |
| proxy | arranque en frío | 10 | 138000 | 153107,5 | 153107,5 | 9 ⚠ muestra pequeña | 70,0 % ⚠ inválida: repetición 1 de 3 (40,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 10 | 176000 | 188000 | 188000 | 18 ⚠ muestra pequeña | 63,3 % ⚠ inválida: repetición 1 de 3 (73,7 %) | — (fila inválida) | — (fila inválida) |
| direct | — | 25 | 149000 | 195000 | 222811 | 75 | 0,0 % | — | — |
| proxy | arranque en frío | 25 | — | — | — | 0 ⚠ muestra pequeña | 100,0 % ⚠ inválida: repetición 1 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 25 | — | — | — | 0 ⚠ muestra pequeña | 100,0 % ⚠ inválida: repetición 1 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |

## pypi

| Destino | Caché | Usuarios | p50 (ms) | p95 (ms) | p99 (ms) | n | % fallos | Sobrecosto p50 | Sobrecosto p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | — | 1 | 8000 | 12000 | 12000 | 39 | 0,0 % | — | — |
| proxy | fría | 1 | 27809 | 27809 | 27809 | 3 ⚠ muestra pequeña | 0,0 % | +19809 ms (+248 %) | +15809 ms (+132 %) |
| proxy | caliente | 1 | 20000 | 21000 | 21000 | 10 ⚠ muestra pequeña | 0,0 % | +12000 ms (+150 %) | +9000 ms (+75 %) |
| direct | — | 5 | 6500 | 9700 | 11838 | 138 | 0,0 % | — | — |
| proxy | arranque en frío | 5 | 36000 | 51504 | 51504 | 13 ⚠ muestra pequeña | 13,3 % ⚠ inválida: repetición 2 de 3 (40,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 5 | 49000 | 52686 | 52686 | 25 ⚠ muestra pequeña | 3,8 % ⚠ inválida: repetición 1 de 3 (16,7 %) | — (fila inválida) | — (fila inválida) |
| direct | — | 10 | 12000 | 15919 | 17936 | 150 | 0,7 % ⚠ inválida: repetición 2 de 3 (1,9 %) | — | — |
| proxy | arranque en frío | 10 | 63712 | 63712 | 63712 | 30 | 0,0 % | — (direct inválida) | — (direct inválida) |
| proxy | caliente | 10 | 137000 | 137000 | 137000 | 26 ⚠ muestra pequeña | 21,2 % ⚠ inválida: repetición 1 de 3 (23,1 %) | — (fila inválida) | — (fila inválida) |
| direct | — | 25 | 46500 | 71500 | 79827 | 83 | 99,3 % ⚠ inválida: repetición 1 de 3 (2,2 %) | — | — |
| proxy | arranque en frío | 25 | 167990 | 167990 | 167990 | 10 ⚠ muestra pequeña | 86,7 % ⚠ inválida: repetición 1 de 3 (96,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 25 | 234000 | 234000 | 234000 | 36 | 52,0 % ⚠ inválida: repetición 1 de 3 (84,0 %) | — (fila inválida) | — (fila inválida) |

## Análisis

<!-- analysis:start -->
Corrida del 2026-12-08 (72 corridas, ~3 h, sin reintentos), con `bench/compose.override.yml`: rate limit 1 000 000/min, `SUPPLY_SHIELD_CACHE_MAX_ENTRIES=200000`, `SUPPLY_SHIELD_REQUEST_TIMEOUT_SECONDS=300` y TTL de metadata y decisiones de 3600 s. Con los valores de fábrica (1024 entradas, 60 s, TTL de 300 s) el bench no puede completarse; ver hallazgos.

Sustituye a la corrida del 2026-12-07, que tenía dos errores de medición: las instalaciones que Locust cancelaba al agotar `--stop-timeout` no se contaban, y una respuesta sin cuerpo (conexión fallida) lanzaba `TypeError` en vez de contar como fallo. Por eso aquella corrida mostraba filas del proxy con 0 % de fallos que en realidad no terminaban, y `pypi_direct_none_u1_r3` escondía 13 988 errores de DNS. Ahora cada corrida caliente empieza además con la caché vacía, y el TTL cubre calentamiento + corrida + `--stop-timeout`.

### Resultado

El proxy **sí vuelve lento** `npm ci` y `pip install` en su estado actual y, con concurrencia, **deja de completar instalaciones**. INV12 no tiene umbral, pero el orden de magnitud es claro:

- **Un usuario (única concurrencia con filas válidas).** npm: 13 s directo frente a ~45 s en frío y ~57 s en caliente (+32-44 s, ×3,5-4,4). PyPI: 8 s frente a ~28 s en frío y ~20 s en caliente (+12-20 s, ×2,5-3,5). La red de este día fue lenta (direct npm tardó 1 s el día anterior), así que conviene leer el sobrecosto absoluto, no la proporción.
- **La caché caliente no ayuda.** En npm la fila caliente es más lenta que la fría con 1, 5 y 10 usuarios; en PyPI solo mejora con 1 usuario. El costo no está en ir al upstream ni en OSV, sino en el trabajo por versión que se repite en cada petición.
- **Con 5 usuarios o más, el sobrecosto del proxy no se puede calcular.** Todas las filas del proxy con concurrencia son inválidas salvo PyPI arranque en frío/10, que no tuvo fallos pero no tiene direct válido con que comparar. En npm fallan el 60-100 % de las instalaciones y con 25 usuarios no termina ninguna; en PyPI fallan entre el 0 y el 87 %. Las pocas que terminan tardan 2-4 min (npm caliente/10: 176 s; PyPI caliente/25: 234 s). Direct completa casi todo con la misma carga.

### Por qué fallan las instalaciones por el proxy

Los `*_failures.csv` y los logs del proxy dan tres causas, todas del proxy:

1. **403 por análisis incompleto (la más frecuente).** Bajo carga, los analizadores de vulnerabilidades y malware agotan su límite de 15 s (`evaluator.analyzer_timeout`). La decisión sale degradada y la regla `known_malware` bloquea por fail-closed: el proxy responde 403 al tarball o wheel de `express`, `react`, `lodash`, `requests`, `urllib3`, `idna`, versiones que direct instala sin problema.
2. **Versión ausente de la metadata** (errores `paquete@versión: paquete@versión`). Es el mismo fallo visto desde el índice: la versión se oculta del packument o del índice simple (`pypi.index.versions_blocked`) y el cliente no la encuentra.
3. **Cancelada al acabar la corrida** (`GreenletExit`). La instalación seguía en curso tras `--stop-timeout` (180 s). Es casi todo lo que pasa con 25 usuarios por npm.

### Causa probable de la lentitud

El proxy evalúa **todas las versiones** de un packument o índice en cada petición, aunque el cliente solo instale una: `react` tiene ~2800, `@types/node` ~2400. Con la caché llena, cada evaluación es un acierto, pero aun así se valida la decisión cacheada, se escribe un `audit.decision` y se reescribe la metadata por versión. Con concurrencia, esas evaluaciones compiten entre sí y con las consultas a OSV, que es lo que acaba disparando los límites de 15 s de la causa 1. No se perfiló el proxy (fuera de alcance); esto sale de los tiempos por petición y de los logs.

### Validez de las filas

- **Válidas:** las seis filas de 1 usuario, direct npm con todas las concurrencias, direct PyPI con 1 y 5 usuarios, y PyPI arranque en frío/10 (0 % de fallos, pero sin direct válido con que comparar).
- **Inválidas por el proxy:** todas las demás filas del proxy, por las tres causas de arriba.
- **Direct PyPI con 10 usuarios, inválida por una cancelación:** `pypi_direct_none_u10_r2` tuvo una sola instalación fallida, cancelada al acabar la corrida (`GreenletExit`), sin errores HTTP; con 53 instalaciones eso es un 1,9 %, por encima del umbral del 1 %. No es un fallo de red.
- **Direct PyPI con 25 usuarios, inválida por la red:** un corte de conexión del lado del cliente en las repeticiones 1 y 2 (`ConnectionResetError`, 1 por repetición) y, en `pypi_direct_none_u25_r3`, un corte de red de la máquina (`WinError 10065`, host no accesible) que dejó a Locust reintentando en bucle: 11 468 fallos, lo que dispara el 99,3 % de la fila. No se repitió: las repeticiones 1 y 2 ya superaban el 1 %.
- **Muestra pequeña (n < 30):** casi todas las filas del proxy, por diseño (una instalación por usuario y repetición en frío) y porque el proxy completa pocas instalaciones por minuto. Conviene leerlas como orden de magnitud.
- **Variación de red:** el RTT fue de 72-349 ms, más alto que el día anterior (26-196 ms), y direct npm tardó 13 s con 1 usuario frente a 1 s. Los números absolutos de direct dependen del día; el sobrecosto del proxy (decenas de segundos) y sus fallos con concurrencia son muy superiores a esa variación.

### Hallazgos para abrir como issues (fuera del alcance de D1-5)

1. **Caché de fábrica insuficiente.** `MemoryCache` de 1024 entradas, con `RedisCache` sin conectar en `main.py`. Una sola pasada del lockfile la desborda y la caché caliente nunca se calienta. El TTL de fábrica (300 s) caduca antes de que acabe una pasada caliente con carga.
2. **Evaluación de todas las versiones en cada petición.** Es el costo dominante incluso con caché. Opciones a estudiar: cachear la metadata ya filtrada por paquete, o evaluar en el camino del tarball solo la versión pedida.
3. **Límite por petición de 60 s (D1-4).** Con la caché fría, `react` lo supera y el cliente recibe 504.
4. **Fail-closed por análisis incompleto bajo carga.** Con 5 usuarios o más, los analizadores agotan sus 15 s y `known_malware` bloquea con 403 versiones limpias. Es la causa principal de que las instalaciones fallen por el proxy y no por direct.
5. **502 hacia el upstream bajo carga**, visto en corridas anteriores, que direct no ve.

Datos de las corridas en `docs/results/latencia/` (CSV de Locust por corrida, `resumen.csv`, `manifest.json`).
<!-- analysis:end -->
