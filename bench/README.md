# Bench de latencia (D1-5)

Mide cuánto agrega el proxy a una instalación frente a ir directo a `registry.npmjs.org` y `pypi.org`, con caché fría, caché caliente y concurrencia de 1, 5, 10 y 25 usuarios. Escribe `docs/results/latencia.md` y los CSV de Locust en `docs/results/latencia/`. Decisiones en el [ADR 0018](../docs/adr/0018-latency-benchmark-locust-real-registries.md).

## Requisitos

1. Docker Desktop en marcha y el stack levantado **con el override del bench** (sube el rate limit para que un 429 no contamine la medición):

   ```bash
   docker compose -f docker-compose.yml -f bench/compose.override.yml up -d --build
   ```

2. Un token de proyecto para el bench:

   ```bash
   uv run python scripts/create_project_token.py bench
   ```

   Pega la entrada que imprime en `config/projects.yaml` y guarda el token.

3. El token va **solo** en la variable `LOCUST_PROJECT_TOKEN`, nunca en la línea de comandos.

## Uso

```bash
LOCUST_PROJECT_TOKEN=ssp_... make bench
```

En Windows (PowerShell), sin `make`:

```powershell
$env:LOCUST_PROJECT_TOKEN = "ssp_..."
uv run python bench/run.py
```

Opciones: `--users 1,5,10,25` (máximo 25), `--duration 60` (segundos por corrida), `--repeat 3`, `--output-dir DIR`, `--target http://localhost:8000` (debe coincidir con `SUPPLY_SHIELD_PROXY_BASE_URL` del contenedor) `--skip-direct` y `--resume` (sigue una matriz cortada: salta las corridas del `manifest.json` que ya tienen su CSV; rechaza reanudar si el manifiesto se midió con otra duración, otro destino, otro `--stop-timeout`, otro `packages.json` u otra capacidad, TTL de caché o rate limit del contenedor). La matriz completa (24 combinaciones × 3 repeticiones) tardó ~2 h el 2026-12-07 (más con la red inestable): una instalación por el proxy dura 35-50 s y cada corrida espera hasta 180 s (`--stop-timeout`) a que termine la instalación en curso.

Antes de medir, `run.py` aborta si:

- `proxy_base_url` del contenedor no coincide con `--target` (las URL de artefacto saldrían hacia otro host);
- el rate limit efectivo no es el del override;
- calentamiento + duración + stop-timeout (180 s) supera el TTL de la caché (la caché caliente caducaría a mitad de la corrida); se comprueba antes de empezar con un calentamiento estimado de 60 s y otra vez con el tiempo real de cada calentamiento;
- algún paquete de `packages.json` no se puede instalar por el proxy (bloqueado por la política, por ejemplo).

Ctrl+C deja `manifest.json` como `incompleto` y no regenera el informe. No corras dos `make bench` a la vez contra el mismo stack: los dos vaciarían la caché del otro.

## Qué mide

- Una **instalación** pide, para cada paquete de `packages.json`, la metadata y luego el artefacto de la versión fijada, leyendo el cuerpo entero. Su duración total es el evento `install:<eco>`.
- Una instalación con un paso fallido va al evento `install:<eco>:failed`: cuenta en el % de fallos, nunca en los percentiles ni en `n`.
- **Caché fría**: antes de cada corrida se vacía Redis y `artifacts_dir`, se recrea `app` (vacía la caché en memoria) y se espera a que el stack responda de verdad. Cada usuario hace una sola instalación; con más de un usuario la fila se llama "arranque en frío".
- **Caché caliente**: se vacía la caché igual que en fría y se hace una instalación sin medir justo antes de la corrida. Así ninguna entrada es más vieja que el calentamiento y la comprobación del TTL es exacta.
- Una instalación que Locust cancela al agotar `--stop-timeout`, o que lanza una excepción inesperada, cuenta como `install:<eco>:failed`: nunca desaparece del informe.
- Cada percentil del informe es la mediana de los percentiles de las repeticiones. Locust redondea los tiempos (≥ 100 ms a decenas, ≥ 1000 ms a centenas).

El bench no guarda ni modifica artefactos: lee los bytes y los descarta.

## Pruebas

- `tests/unit/bench/`: sin red ni Docker (`make test`).
- `tests/integration/test_bench_smoke.py`: humo de 5 s, integridad de hashes y destino direct, contra el stack real (`make test-integration` con `LOCUST_PROJECT_TOKEN`).
