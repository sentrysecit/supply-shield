# Latencia del proxy (D1-5)

> Generado por `make bench` el 2026-12-07 18:51 UTC. Todo lo que está fuera del bloque de análisis se regenera.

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
| Commit | d255a18+dirty |
| RTT registry.npmjs.org | 26 ms (5/5) |
| RTT pypi.org | 59 ms (5/5) |
| RTT files.pythonhosted.org | 196 ms (5/5) |

## Configuración

| Dato | Valor |
| --- | --- |
| Destino proxy | http://localhost:8000 |
| Duración por corrida | 60 s |
| Usuarios | 1, 5, 10, 25 |
| Repeticiones | 3 |
| Rate limit efectivo (peticiones/min) | 1000000 |
| TTL de la caché (s) | metadata 300, decisiones 300 |
| Lockfile npm | express@5.3.0, lodash@4.18.1, @types/node@26.6.6, react@19.3.1, chalk@6.0.1 |
| Lockfile pypi | requests@2.34.2, urllib3@2.8.0, idna@3.20, certifi@2026.10.23, typing-extensions@4.16.0 |

## npm

| Destino | Caché | Usuarios | p50 (ms) | p95 (ms) | p99 (ms) | n | % fallos | Sobrecosto p50 | Sobrecosto p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | — | 1 | 1000 | 4800 | 6800 | 107 | 0,0 % | — | — |
| proxy | fría | 1 | 21844 | 21844 | 21844 | 3 ⚠ muestra pequeña | 0,0 % | +20844 ms (+2084 %) | +17044 ms (+355 %) |
| proxy | caliente | 1 | 17500 | 19719 | 19719 | 8 ⚠ muestra pequeña | 42,9 % ⚠ inválida: repetición 3 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |
| direct | — | 5 | 1300 | 2000 | 2400 | 450 | 0,0 % | — | — |
| proxy | arranque en frío | 5 | 38160 | 38807 | 38807 | 15 ⚠ muestra pequeña | 0,0 % | +36860 ms (+2835 %) | +36807 ms (+1840 %) |
| proxy | caliente | 5 | 45000 | 48681 | 48681 | 25 ⚠ muestra pequeña | 0,0 % | +43700 ms (+3362 %) | +46681 ms (+2334 %) |
| direct | — | 10 | 2100 | 9400 | 16000 | 476 | 0,0 % | — | — |
| proxy | arranque en frío | 10 | 64500 | 70221,5 | 70221,5 | 20 ⚠ muestra pequeña | 4,8 % ⚠ inválida: repetición 3 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 10 | 78000 | 88000 | 88000 | 34 | 0,0 % | +75900 ms (+3614 %) | +78600 ms (+836 %) |
| direct | — | 25 | 4800 | 7300 | 8900 | 924 | 0,0 % | — | — |
| proxy | arranque en frío | 25 | 173500 | 178905 | 178905 | 48 | 15,8 % ⚠ inválida: repetición 1 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |
| proxy | caliente | 25 | 204000 | 225000 | 225367,5 | 44 | 37,1 % ⚠ inválida: repetición 2 de 3 (100,0 %) | — (fila inválida) | — (fila inválida) |

## pypi

| Destino | Caché | Usuarios | p50 (ms) | p95 (ms) | p99 (ms) | n | % fallos | Sobrecosto p50 | Sobrecosto p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | — | 1 | 710 | 920 | 1276 | 386 | 0,0 % | — | — |
| proxy | fría | 1 | 7354 | 7354 | 7354 | 3 ⚠ muestra pequeña | 0,0 % | +6644 ms (+936 %) | +6434 ms (+699 %) |
| proxy | caliente | 1 | 6800 | 10000 | 10000 | 21 ⚠ muestra pequeña | 0,0 % | +6090 ms (+858 %) | +9080 ms (+987 %) |
| direct | — | 5 | 480 | 790 | 1000 | 1259 | 0,0 % | — | — |
| proxy | arranque en frío | 5 | 23904 | 23904 | 23904 | 15 ⚠ muestra pequeña | 0,0 % | +23424 ms (+4880 %) | +23114 ms (+2926 %) |
| proxy | caliente | 5 | 17000 | 40573 | 40573 | 120 | 0,0 % | +16520 ms (+3442 %) | +39783 ms (+5036 %) |
| direct | — | 10 | 610 | 820 | 1000 | 2925 | 0,0 % | — | — |
| proxy | arranque en frío | 10 | 32000 | 34000 | 34000 | 30 | 0,0 % | +31390 ms (+5146 %) | +33180 ms (+4046 %) |
| proxy | caliente | 10 | 33000 | 36939 | 36939 | 60 | 0,0 % | +32390 ms (+5310 %) | +36119 ms (+4405 %) |
| direct | — | 25 | 1000 | 1500 | 3800 | 3164 | 0,0 % | — | — |
| proxy | arranque en frío | 25 | 90000 | 90899 | 90899 | 75 | 0,0 % | +89000 ms (+8900 %) | +89399 ms (+5960 %) |
| proxy | caliente | 25 | 87000 | 88000 | 88000 | 75 | 0,0 % | +86000 ms (+8600 %) | +86500 ms (+5767 %) |

## Análisis

<!-- analysis:start -->
Corrida del 2026-12-07 (72 corridas, ~2 h, sin interrupciones), con `bench/compose.override.yml`: rate limit 1 000 000/min, `SUPPLY_SHIELD_CACHE_MAX_ENTRIES=200000` y `SUPPLY_SHIELD_REQUEST_TIMEOUT_SECONDS=300`. Con los valores de fábrica (1024 entradas, 60 s) el bench no puede completarse; ver hallazgos.

### Resultado

El proxy **sí vuelve lento** `npm ci` y `pip install` en su estado actual. INV12 no tiene umbral, pero el orden de magnitud es claro:

- **Un usuario.** npm: 1,0 s directo frente a ~22 s en frío y ~17,5 s en caliente (×17-22). PyPI: 0,7 s frente a ~7 s en frío y en caliente (×10).
- **La caché caliente apenas ayuda.** Con 1 usuario, caliente ≈ fría en los dos ecosistemas, y con 5 y 10 usuarios la fila caliente de npm es incluso más lenta que la de arranque en frío. El costo no está en ir al upstream ni en OSV (eso sí se cachea), sino en el trabajo por versión que se repite en cada petición.
- **No escala con la concurrencia.** Direct casi no cambia de 1 a 25 usuarios (npm 1,0 → 4,8 s; PyPI 0,7 → 1,0 s). Por el proxy, el p50 crece casi lineal con los usuarios (npm caliente 17,5 → 45 → 78 → 204 s; PyPI 6,8 → 17 → 33 → 87 s): las peticiones se atienden prácticamente en serie. Es el patrón de trabajo de CPU dentro del bucle de eventos, no de espera de red.

### Causa probable

El proxy evalúa **todas las versiones** de un packument o índice en cada petición, aunque el cliente solo instale una: `react` tiene ~2800, `@types/node` ~2400. Con la caché llena, cada evaluación es un acierto, pero aun así se valida la decisión cacheada, se escribe un `audit.decision` y se reescribe la metadata por versión. Solo el packument de `react` tarda ~14 s con todas sus decisiones en caché. Los paquetes con pocas versiones (`chalk`, `idna`) cuestan 1-3 s. No se perfiló el proxy (fuera de alcance); esto sale de los tiempos por petición y de los logs.

### Validez de las filas

- **Inválidas (> 1 % de fallos), todas de npm por el proxy:**
  - 502 del proxy al traer del upstream: `caliente/1` (repetición 3) y `caliente/25` (repetición 2, `express`).
  - Versión ausente de la metadata: `arranque en frío/10` y `/25` (`@types/node`, `react`). OSV no respondió a tiempo, la decisión salió degradada y la versión se ocultó como bloqueada (fail-closed).
  - En las mismas horas, las corridas direct tuvieron **0 % de fallos**: los errores son del proxy bajo carga, no de la red.
- **Muestra pequeña (n < 30):** casi todas las filas frías con 1-5 usuarios, por diseño (una instalación por usuario y repetición). Sus percentiles son poco más que tres o quince medidas y conviene leerlos como orden de magnitud.
- **Variación de red:** el RTT medido fue bajo (26-196 ms) y direct fue estable. En días anteriores la red de la misma máquina dio direct npm de ~12 s y varios 502/OSV caídos, así que los números absolutos de direct dependen del día. El sobrecosto del proxy (decenas de segundos) es muy superior a esa variación.

### Hallazgos para abrir como issues (fuera del alcance de D1-5)

1. **Caché de fábrica insuficiente.** `MemoryCache` de 1024 entradas, con `RedisCache` sin conectar en `main.py`. Una sola pasada del lockfile la desborda y la caché caliente nunca se calienta.
2. **Evaluación de todas las versiones en cada petición.** Es el costo dominante incluso con caché. Opciones a estudiar: cachear la metadata ya filtrada por paquete, o evaluar en el camino del tarball solo la versión pedida.
3. **Límite por petición de 60 s (D1-4).** Con la caché fría, `react` lo supera y el cliente recibe 504.
4. **Fragilidad ante OSV lento.** Las decisiones degradadas ocultan versiones válidas; bajo concurrencia hacen fallar instalaciones que direct completa.
5. **502 hacia el upstream bajo carga**, que direct no ve.

Datos de las corridas en `docs/results/latencia/` (CSV de Locust por corrida, `resumen.csv`, `manifest.json`).
<!-- analysis:end -->
