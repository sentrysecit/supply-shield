# Latencia del proxy (D1-5)

> Generado por `make bench` el 2026-12-03 10:00. Todo lo que está fuera del bloque de análisis se regenera.

## Cómo leer las tablas

- Cada percentil es la **mediana de los p50/p95/p99 de las repeticiones**, no un percentil calculado sobre todas las instalaciones juntas.
- Resolución de Locust: redondea los tiempos de 100 ms o más a decenas y los de 1000 ms o más a centenas. Diferencias menores no se distinguen del ruido.
- `n` son las instalaciones exitosas. Una fila con más de 1 % de fallos es **inválida**; una con menos de 30 instalaciones es una **muestra pequeña**.
- Caché `fría` (1 usuario) o `arranque en frío` (más usuarios): solo cuenta la primera instalación de cada usuario después de vaciar la caché.
- Sobrecosto: proxy menos direct, con la misma concurrencia.

## Entorno

| Dato | Valor |
| --- | --- |
| SO | Windows 11 |

## Configuración

| Dato | Valor |
| --- | --- |
| Duración | 60 s |

## npm

| Destino | Caché | Usuarios | p50 (ms) | p95 (ms) | p99 (ms) | n | % fallos | Sobrecosto p50 | Sobrecosto p95 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| direct | — | 1 | 120 | 200 | 300 | 40 | 0,0 % | — | — |
| proxy | fría | 1 | 400 | 900 | 900 | 3 ⚠ muestra pequeña | 0,0 % | +280 ms (+233 %) | +700 ms (+350 %) |
| proxy | caliente | 1 | 180 | 250 | 300 | 40 | 2,4 % ⚠ inválida | — (fila inválida) | — (fila inválida) |

## Análisis

<!-- analysis:start -->
_Pendiente: escribir el análisis a mano._
<!-- analysis:end -->
