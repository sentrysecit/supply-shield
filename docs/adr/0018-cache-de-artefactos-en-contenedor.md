# 0018. Caché de artefactos en el contenedor

- **Estado**: Aceptado
- **Fecha**: 2026-12-05

## Contexto

El proxy necesita una caché de artefactos en disco para que una segunda instalación no vuelva a descargar el mismo paquete y para que un reinicio del contenedor no la vacíe. La tienda de artefactos (`ArtifactStore`, todo 4) es un almacén dirigido por contenido que verifica el hash antes de servir, nunca modifica los bytes y siempre aplica la decisión de política antes de consultar la caché. Por defecto está desactivada y el tope de bytes totales no evicta nada: una vez alcanzado, los nuevos artefactos simplemente no se cachean.

El contenedor corre como usuario no root (`app`) y el directorio por defecto `.artifacts` resolvería a `/app/.artifacts`, que el usuario `app` no puede crear. Además, la caché de decisión usa Redis como backend, pero el entorno de producción (`SUPPLY_SHIELD_ENVIRONMENT=production`) rechaza una URL `redis://` sin contraseña ni `rediss://` (validador de todo 3), por lo que compose no puede activar `SUPPLY_SHIELD_CACHE_BACKEND` sin romper el arranque.

## Decisión

- El Dockerfile crea `/var/lib/supply-shield/artifacts` y le hace `chown app:app` antes de `USER app`, para que el usuario no root pueda escribir en él.
- El servicio `app` de compose activa sólo `SUPPLY_SHIELD_ARTIFACT_CACHE_ENABLED="true"` y `SUPPLY_SHIELD_ARTIFACTS_DIR=/var/lib/supply-shield/artifacts`. No se define `SUPPLY_SHIELD_CACHE_BACKEND`: la caché de decisión permanece en memoria.
- Se añade un volumen nomeado `artifacts_data` montado en `/var/lib/supply-shield/artifacts` para que la caché persista entre reinicios.
- `.artifacts/` se añade a `.gitignore` y a `.dockerignore` para que nunca se commitee ni se bakee en la imagen.
- La decisión de política se toma siempre antes de consultar la caché (invariante de todo 6): una versión bloqueada devuelve 403 aunque su artefacto ya esté guardado, y la tienda no se modifica.
- Se asume una única réplica del contenedor; no se replica la caché entre nodos.
- La lectura del documento ADR 0005 y el README documentan las tres variables.

## Alternativas consideradas

- **Activar también `SUPPLY_SHIELD_CACHE_BACKEND=redis`**: descartado porque el entorno de producción rechaza `redis://redis:6379/0` (exige `rediss://` con contraseña) y el contenedor haría crash-loop.
- **Montar el volumen de sólo lectura**: descartado porque el usuario `app` necesita escribir en el directorio de caché.
- **Activar la caché por defecto en el código**: descartado porque el plan exige que esté desactivada por defecto y que el operador la active explícitamente.

## Consecuencias

- Más fácil: segunda instalación sin re-descarga, reinicio del contenedor sin perder la caché, hash verificado antes de servir.
- Más difícil: el tope de bytes sin evicción puede dejar de cachear nuevos artefactos cuando se llena el disco; no hay replicación de caché entre réplicas (una sola asumida).
- La caché de decisión queda en memoria por seguridad: cualquiera que pueda alcanzar Redis podría escribir una decisión de `allow`; en producción se exige `rediss://` con contraseña, y el compose de desarrollo deja el backend desactivado aunque publica el puerto de Redis.
- Limitación del alcance D5-7: la caché cubre sólo los artefactos (tarballs y wheels), no las consultas de metadatos; el packument de npm se sigue obteniendo en cada petición, así que una segunda instalación aún consulta el registro para metadatos.
