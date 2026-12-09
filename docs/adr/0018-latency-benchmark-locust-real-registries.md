# 0018. Bench de latencia con Locust contra los registros reales

- **Estado**: Aceptado
- **Fecha**: 2026-12-03

## Contexto

INV12 pide saber cuánto agrega el cortafuegos a `npm ci` y `pip install` frente a ir directo al registro, con caché fría, con caché caliente y con concurrencia creciente, reportando p50, p95 y p99. No hay umbral: se mide y se reporta. La medición tiene que poder repetirse con un comando y su lógica tiene que probarse sin red.

El plan de pruebas estricto de D1-5 encontró formas en que una tabla así miente sin que nadie lo note. Las tres que obligan a decidir algo son:

- **H1**: Locust cuenta los fallos en `Request Count` y en los percentiles. Un 403 de 5 ms bajaría el p50 del proxy y el sobrecosto podría salir negativo.
- **H2**: una corrida "fría" de 60 s solo está fría en la primera instalación de cada paquete; el resto va con caché caliente.
- **H8**: Locust redondea los tiempos antes de calcular percentiles, y la mediana de tres p99 no es el p99 de ningún conjunto real de instalaciones.

## Decisión

- **Herramienta**: Locust (`uv add --dev locust`). Es Python, su lógica se prueba con pytest y escribe percentiles en CSV. No entra en la imagen.
- **Upstream**: los registros reales. "Directo" es `registry.npmjs.org` y `pypi.org`/`files.pythonhosted.org`. La variación de la red se controla intercalando direct y proxy en cada concurrencia, repitiendo (`--repeat 3`) y declarando el RTT medido.
- **Entorno**: el stack de `docker compose` con `bench/compose.override.yml`, que sube el rate limit, `SUPPLY_SHIELD_CACHE_MAX_ENTRIES` (de 1024 a 200 000) `SUPPLY_SHIELD_REQUEST_TIMEOUT_SECONDS` (de 60 a 300, el `fetch-timeout` de npm) y los TTL de metadata y decisiones (de 300 a 3600 s) solo para el bench. Una corrida caliente dura calentamiento + `--duration` + `--stop-timeout`, más que 300 s; por eso cada corrida caliente parte de una caché recién vaciada y `run.py` comprueba que ese total quepa en el TTL. Una instalación cancelada al agotar `--stop-timeout` cuenta como fallo, y `--resume` guarda una huella de la configuración (duración, destino, stop-timeout, lockfile y los ajustes efectivos del contenedor: capacidad y TTL de la caché, rate limit) para no mezclar corridas. Con 60 s, el packument o el tarball de `react` en frío (≈2800 versiones evaluadas contra OSV) devolvía 504 y la comprobación previa del bench no podía pasar. La caché de fábrica no cabe una pasada del lockfile: el proxy guarda una decisión por versión del packument (`react` y `@types/node` tienen miles), el LRU se vacía y la caché caliente mide lo mismo que la fría (comprobado el 2026-12-05: ~45 s caliente frente a ~50 s fría en npm). Es un hallazgo del proxy que se reporta aparte; el bench mide con la caché ajustada y lo declara en el informe. Locust corre con `--stop-timeout` para que la instalación en curso termine al acabar `--run-time`: sin eso, una corrida fría de una sola instalación más larga que la duración queda con n=0. El override se aplica recreando `app` (`up --force-recreate`): `restart` no relee la configuración.
- **H1**: una instalación fallida se emite con otro nombre, `install:<eco>:failed`. Los percentiles y `n` salen solo de `install:<eco>`; los fallos solo alimentan el % de fallos.
- **H2**: la caché fría se prepara antes de **cada** corrida fría (vaciar Redis y `artifacts_dir`, recrear `app`, esperar a `/readyz`, a Redis y a una petición de metadata real) y se verifica que quedó vacía. En esa corrida cada usuario instala **una sola vez** (`--one-shot`) y Locust termina. Con más de un usuario la fila se llama "arranque en frío". La caché fría da muestras pequeñas (`n` = usuarios × repeticiones) y el informe lo marca.
- **H8**: no se corrige; se declara. El informe publica la resolución de Locust y llama a cada valor "mediana de los p50/p95/p99 de las repeticiones".
- El informe solo lee los CSV del manifiesto de la corrida actual, marca como inválida una fila con más de 1 % de fallos y como muestra pequeña una con menos de 30 instalaciones, y aborta si el token del proyecto aparece en cualquier archivo generado.

## Alternativas consideradas

- **k6**: no está instalado y sus escenarios en JavaScript no se prueban con la suite.
- **Upstream falso local**: aislaría el sobrecosto puro del proxy, pero no mide lo que vive un desarrollador. Queda como trabajo futuro.
- **`npm ci` y `pip install` cronometrados**: miden también el cliente (resolución, extracción, disco) y no dan percentiles bajo concurrencia.
- **Caché fría como carga de 60 s**: descartada por H2, la fila sería caliente con otra etiqueta.

## Consecuencias

- `make bench` regenera `docs/results/latencia.md` en unos 90 minutos; el análisis escrito a mano se conserva entre corridas.
- Los números dependen de la red del día: no son comparables entre máquinas, solo dentro de un mismo informe.
- Hoy la app usa caché en memoria; vaciar Redis y `artifacts_dir` no cambia nada, pero queda preparado para cuando se usen. Si la readiness empieza a escribir en Redis, la verificación de caché fría fallará en vez de mentir.
- Importar Locust aplica el *monkey-patch* de gevent: las pruebas de `locustfile.py` corren en un subproceso y ningún otro módulo de `bench/` lo importa.
