# PS4 14.04 — Notas de investigación y progreso (Español)

Archivo privado de investigación del trabajo browser→kernel en PS4 14.04.
Es un cuaderno de laboratorio, no un jailbreak. Nada de esto es todavía un
exploit de kernel funcional para 14.04.

## Resumen

| Elemento | Estado |
|---|---|
| Cadena WebKit + R/W de usuario en 14.04 | **FUNCIONA** (censo 302, lecturas reales de `/dev`, `PRIMITIVE-OK`) |
| Etapa de RIP de kernel (UAF `apm` de Afterglow) | **AUSENTE** en 14.04: `apm d_close` es un stub no-op |
| Lane cdev/kqueue | **CERRADA** (105 cdevsw auditados; solo `apm` tenía la forma) |
| Lane de filtros kqueue | **CERRADA** (PROC/AIO/custom; poll/select probado) |
| `/dev/dmem0` `d_ioctl` | **VIVA**, pero sin primitivo de CPU |
| Último candidato `0x80188008` | **RESUELTO**: configurador de ventanas GC, no primitivo |
| `poll`/`select` vs `close` | **PROBADO**: POLLNVAL, sin UAF; cerrado |
| Tabla de patches de kernel 14.04 | **15/15 verificados** contra dump (offline) |
| HEN 14.04 | Compilado y verificado estáticamente; **no ejecutado en hardware 14.04** |
| Veredicto del probe público | `BLOCKED no clone device opens with per-open numbered units` |

## Qué es este repo

- Registro de la investigación 14.04: verificación del dump, auditorías
  cdev/kqueue, alcanzabilidad de ioctls de dispositivo, fuzzer del browser y
  todos los resultados negativos que cerraron lanes.
- Descripción reproducible de la superficie restante: `/dev/dmem0` ioctl y las
  ventanas direct-map de dmem.

## Qué no es

- No es un jailbreak, ni un payload, ni una promesa de que 14.04 sea explotable.
- No contiene credenciales, claves privadas ni el dump de 44 MB.
- No recomienda ejecutar payloads ring-0 a ciegas en una consola.

## Laboratorio

| Rol | Detalle |
|---|---|
| Objetivo | PS4 14.04 (build `r231040/release_branches/release_14.040`, 26 nov 2026) |
| Secundaria | PS4 11.00 como unidad de control |
| Entrega | Navegador PS4 → `launch.html` → `jb-g.js` → `afterglow-g.js` |
| Servidor | HTTP local; logs en `/tail` y `/ag_log` |
| Restricción | Sin actualizaciones; sin escrituras ring-0 a ciegas; juego/homebrew prescindible |

Las IPs de LAN se redactan como `<lab-ip>` y `<pc-ip>`.

## Estructura

```
README.md                 (inglés)
README.es.md              (este archivo)
docs/                     (inglés)
docs/es/                  (español)
  00-ESTADO.md
  03-DMEM0-IOCTL.es.md
  06-PROXIMOS-PASOS.es.md
  09-FILTROS-KQUEUE.es.md
  10-CVE-REPLAY.es.md
artifacts/
PUBLISH.md
```

## Seguridad y ética

- Investigación en una consola propia, con datos que puedes perder.
- La consola 14.04 se trata como prescindible para pruebas de navegador; el HDD
  de 2 TB no se toca.
- Las escrituras de kernel solo se intentan tras una auditoría byte a byte y un
  plan de lectura de verificación.
- No se acepta ninguna actualización en ninguna consola.

## Fecha de estado

2026-12-13.
