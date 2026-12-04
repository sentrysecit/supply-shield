# Logs, métricas y auditoría

Cada petición HTTP recibe un id. Si el cliente manda `X-Request-Id` y el valor es corto y solo tiene letras, números, punto, guion o guion bajo, se reutiliza. Si no, el proxy genera uno. La respuesta lo devuelve en ese mismo encabezado, y todos los logs de esa petición lo llevan. El CLI genera un id por cada `supply-shield scan`.

Los logs salen por stderr, en JSON cuando `SUPPLY_SHIELD_ENVIRONMENT=production`. Se redactan las claves que son un secreto (`token`, `authorization`, `password`, `secret`, `api_key` y las que terminan en `_token`, `_password`, `_secret` o `_api_key`). `token_id` y `key_id` se quedan, porque identifican un registro y no son la credencial. Dentro del texto, en cualquier nivel y también en la traza, `bearer` y `basic` no distinguen mayúsculas, y el usuario de una URL (`https://user:secreto@...`) se sustituye. Un 500 también lleva `X-Request-Id`.

`GET /metrics` no pide token, igual que `/healthz`, y responde el texto de Prometheus:

| Métrica | Qué cuenta |
| --- | --- |
| `supply_shield_http_request_duration_seconds` | Latencia por ruta (la plantilla, no el nombre del paquete) y ecosistema (`npm`, `pypi` o `api`). El p95 es `histogram_quantile(0.95, ...)`. |
| `supply_shield_decisions_total` | Decisiones servidas, una por paquete respondido, etiquetadas por acción (`allow`, `warn`, `block`). |
| `supply_shield_findings_total` | Hallazgos de cada cálculo, por regla y modo (`block`, `warn`, `log`). Si un detector no termina, cuenta su `on_failure`. Un acierto de caché no los vuelve a contar. |
| `supply_shield_cache_lookups_total` | Aciertos y fallos de la caché, por tipo. |
| `supply_shield_upstream_errors_total` | Fallos al hablar con un registro, por tipo de error y host. Un host que no parece un nombre queda como `other`. |

Cada decisión que se sirve deja un evento `audit.decision`: proyecto, build, purl, acción, si salió de la caché, si está degradada, reglas, advisories y motivos. No incluye el token.
