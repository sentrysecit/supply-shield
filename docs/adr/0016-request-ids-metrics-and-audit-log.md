# 0016. Id de petición, métricas y log de auditoría

- **Estado**: Aceptado
- **Fecha**: 2026-12-01

## Contexto

El motor ya decide por paquete, pero un fallo en producción no se podía seguir de punta a punta: los logs no compartían un id, no había forma de ver la latencia ni los bloqueos por regla, y una decisión no dejaba rastro fuera de la base. La salida JSON del CLI comparte stdout con quien llama al comando.

## Decisión

Usaremos un id por petición HTTP (y uno por ejecución del CLI), propagado con las context vars de structlog y devuelto en `X-Request-Id`. Las métricas viven en `GET /metrics`, sin token, con etiquetas de baja cardinalidad: la plantilla de la ruta, el ecosistema, la regla y el modo. Cada decisión servida escribe un evento `audit.decision`. Los logs van a stderr y un processor tapa tokens, contraseñas y valores `Bearer ` o `Basic `.

## Alternativas consideradas

- **Un Summary de Prometheus para imprimir el p95 dentro de `/metrics`**: el número se ve sin PromQL, pero no se puede agregar entre procesos. El histograma sí, y el p95 se calcula con `histogram_quantile`.
- **Guardar la auditoría solo en la tabla `decisions`**: esa tabla ya existe para el escaneo que persiste, y no cubre una decisión que no llegó a la base ni el id de la petición.

## Consecuencias

- Un bloqueo se puede contar por regla y seguir en los logs con el mismo id de la petición.
- `/metrics` queda abierto en el mismo puerto que `/healthz`. Quien lo publique debe tratarlo como una sonda, no como una API de usuario.
- El re-escaneo y los webhooks pueden engancharse al evento `audit.decision` sin cambiar el motor.
