# 00 — Estado, decisiones y bloqueos

Fecha: 2026-12-13.

## Objetivo

Obtener ejecución de kernel en PS4 14.04 desde la entrada WebKit/navegador.
La consola 11.00 es la unidad de control. El trabajo público de 14.04
(idntusemodz) se sigue como referencia, no se confía a ciegas.

## Estado actual en un párrafo

La cadena WebKit y el primitivo de lectura/escritura de usuario funcionan en
14.04: el fuzzer llega a `PRIMITIVE-OK`, el censo de stubs de libkernel da
`hits=302` y los nodos `/dev` se pueden abrir y leer. La escalada de kernel de
la cadena pública de 14.02 (UAF de `apm` + knote de kqueue) ya no existe: en
14.04 `apm d_close` es un stub no-op y el clon liberado nunca se puede crear.
Una auditoría de las 105 entradas de `cdevsw` no encontró ningún hermano con la
misma forma de vida `kqfilter`+`close`. La única superficie viva y alcanzable
es el `d_ioctl` de `/dev/dmem0`; su mapa de comandos está decodificado y el
último candidato, `0x80188008`, se resolvió offline: es un configurador de
ventanas GC (`gc/vm.c`), no un primitivo. Los filtros genéricos de kqueue
(PROC/AIO/custom) también están cerrados, y `poll`/`select` vs `close` se
probó en hardware: devuelve `POLLNVAL` sin UAF. **No hay kernel R/W en 14.04
todavía.**

## Decisiones tomadas

| Decisión | Razón |
|---|---|
| Usar el dump de kernel 14.04 como verdad | SHA-256 `02a24fef…f3563`; `verify_kern1404.py` 15/15 patches + 2/2 HEN hooks |
| Cerrar la lane kqueue/knote | `knote_fdclose` idéntico a 14.02; auditoría de 105 cdevsw: solo `apm` |
| Tratar `dce` como señuelo para la forma UAF | solo acepta `EVFILT_EMPTY (-13)`; `knlist_add` y siempre EINVAL; knlist estática nunca recorrida |
| Corregir la conclusión “dmem es ENODEV” | `open(O_RDWR)` y `d_ioctl` no se habían probado; el dispatch de `dmem0` es alcanzable |
| Una carga pesada por proceso limpio | cada `launch.html` fija ~137 MB; 5–9 cargas agotan el WebProcess |
| No disparar `0x80188008` a ciegas | resuelto offline: configurador GC, no primitivo |
| Parar el race `close`+`kevent` | lane cerrada; el harness además hace thrashing en el alloc de 64 KB |
| Probar `poll`/`select` + `close` con un solo hilo | clase selfd (CVE-2026-45251); en 14.04 `thr_new` funciona y `poll=209`/`select=93` están presentes |

## Bloqueos

1. **No hay RIP de kernel ni escritura arbitraria en 14.04.** Es la etapa que
   falta.
2. **No queda candidato de dispositivo/ioctl.** `0x80188008` es un
   configurador GC; el resto es object-scoped o page-less.
3. **Techo de memoria del WebProcess.** Una carga pesada por proceso; el probe
   completo puede superar el watchdog de 45 s y mostrar un “exploit failed”
   cosmético.
4. **Sin ruta HDMI/BD-RE en este laboratorio.** BD-J queda fuera de alcance.

## Resumen de lanes

| Lane | Veredicto | Evidencia |
|---|---|---|
| UAF de clon `apm` (cadena 14.02) | **MUERTA** | `apm d_close = caa131c0`; `apm_free_clone` huérfana en `ca7cd1f0` |
| UAF kqueue/knote en otros cdevs | **MUERTA** | 105 cdevsw; 15 candidatos kqfilter; solo `apm` |
| Filtro kqueue de `dce` | **SEÑUELO** | solo `EVFILT_EMPTY (-13)`; `knlist_add`; EINVAL; `0x80308217` ausente |
| Contexto ioctl de `dce` (p15) | **LIMPIO en hardware** | `dup=e16`, `d1=0x0`, `d2=e22`, `r1=0x0`; sin doble free |
| Comandos flip de `dce` (p16) | **probado** | `0x00..0x25`, `c204/c206/c207` con `0xa5a5`; sin primitivo |
| `dmem0` `d_ioctl` | **VIVA, sin primitivo CPU** | abre O_RDWR; `bad=e22`; dispatch alcanzable |
| Ioctls restantes de `dmem0` | **MUERTA (CPU)** | gestión de rangos/árbol, ventanas GC, lookup de nombre, TLB; sin `copyin/out` |
| `0x80188008` | **MUERTA** | `0x4d0ac0` (`gc/vm.c`): tabla de ventanas GC, sin `vm_map`/copia |
| Filtros kqueue PROC/AIO | **CERRADOS** | `exit1` limpia `p_klist`; AIO limpia `obj+0x70` antes del free |
| Filtros custom 12–22 | **CERRADOS** | SDMA/dbggc/cpumode/REGMGR: global o fd-backed; sin dangle por objeto |
| `poll`/`select` vs `close` | **CERRADO** | p50: close dentro del `poll` → POLLNVAL, sin crash |
| GC/GPU | **MUERTO (browser)** | `gbase` no abre; `dmem0 mmap` EPERM; sin submission GPU |
| Replay CVE / netcontrol | **NEGATIVO** | CVE-2020-7457 parcheado; netcontrol necesita cambio de credencial |
| Superficie de syscalls Sony | **mapeada** | 302 stubs / 298 únicos; mapa presente/ausente público |
| Tabla de gadgets WebKit | **probada** | WebKit 14.04 byte-idéntico a 14.02; 14/14 checks |
| Tabla de patches kernel | **probada offline** | 15/15 + 2/2 HEN hooks |
| Payload HEN 14.04 | **compilado, no ejecutado** | 515.328 B, SHA-256 `345f5598…e4d46` |

## Ejecuciones en hardware (browser)

| Ejecución | Resultado |
|---|---|
| Fuzzer p19, 18 casos | todos llegaron a `done`; sin freeze/panic |
| Censo `stubs` | `hits=302`, `count=298`, `sony=117`, `min=1`, `max=677`, `spinOff=63674` |
| `mutate` 12 syscalls | ver `04-HARNESS.md`; sin freeze |
| `race-close` p41–p44 | llegó a `reg rv=0`; `thr rv=0` tras ~3 min; thrashing; sin panic |
| `dmem-ioctl` p45 | `bad=e22 q2=0x0 q15=0x0 q17=e2`; `done` |
| `dce-ctx` p45 | secuencia p15 limpia, `d2=e22`; `out` no es puntero de kernel |
| `poll-late` p50 | `post-thr rv=0`; `poll rv=1 revents=0x20` (POLLNVAL); `done`; sin crash |
| Probe público `afterglow=probe` | llegó a `PRIMITIVE-OK`; veredicto `BLOCKED…`; aviso rojo = watchdog de 45 s |

## Siguiente acción

Ver `06-PROXIMOS-PASOS.es.md`: la búsqueda estática y las lanes públicas están
agotadas. Un port a 14.04 necesita un bug **genuinamente nuevo** (con trigger
nuevo) o una entrada privilegiada (BD-J), no un re-target de un primitivo
conocido.
