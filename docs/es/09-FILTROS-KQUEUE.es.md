# 09 — Vida de los filtros kqueue (lane nueva)

Estado: **auditada y cerrada.** Esta lane no la cubre la auditoría pública de
105 cdevsw: trata de los filtros genéricos de `kqueue` (proc, AIO, vnode,
custom de Sony), no del `d_kqfilter` de un cdev.

## Cómo se encontró la tabla

El dump tiene `sysent` relocalizado, así que los handlers son legibles:

| Syscall | Handler (VA) | Offset de fichero |
|---|---|---|
| `kqueue` (362) | `0xffffffffca76cf20` | `0xe4f20` |
| `kevent` (363) | `0xffffffffca76d420` | `0xe5420` |
| `jitshm_create` (533) | `0xffffffffca78eed0` | `0xf0ed0` |

`kevent` llama a `0xe56b0`; el registro es `0xe4760`. El registro indexa
`sysfilt_ops` por `~filter`:

```
tabla = file 0x1a31150
entrada = 16 bytes: { struct filterops *fops; uint64_t refcount; }
filter -1 -> idx 0, filter -2 -> idx 1, ...
```

La tabla tiene **24 entradas** (PS4 añade filtros custom más allá de los nueve
de FreeBSD). Cada `fops` es `{ int f_isfd; int f_flags; attach; detach; event; }`.

## Filtros clave

| idx | filtro | attach | detach | event | objeto / knlist |
|---|---|---|---|---|---|
| 2 | `-3` AIO | `0x21f00` | `0x21f40` | `0x21f80` | objeto en `kn+0x60`, knlist `obj+0x70` |
| 4 | `-5` PROC | `0xe7ec0` | `0xe80f0` | `0xe81a0` | `proc` en `kn+0x60`, `p_klist` en `p+0x9b0` |
| 6 | `-7` TIMER | `0xe8210` | `0xe8310` | `0xe8350` | callout |
| 10 | `-11` SIGNAL | `0xe8450` | `0xe8470` | `0xe8480` | lista de señales del proceso |
| 11 | `-12` USER | `0xe8580` | `0xe86e0` | `0xe7730` | evento de usuario |
| 12 | `-13` custom | `0x50e090` | `0x50e160` | `0x50e210` | por objeto |
| 13 | `-14` custom (zona GC) | `0x4df9c0` | `0x4dfad0` | `0x4dfaf0` | knlist global |
| 17 | `-18` custom (isfd=1) | `0x5cfdc0` | `0x5cfed0` | `0x5cfef0` | fd-backed |
| 20 | `-21` custom (isfd=1) | `0x4e13a0` | `0x4e1450` | `0x4e1480` | fd-backed |
| 21 | `-22` custom (isfd=1) | `0x4e61d0` | `0x4e6240` | `0x4e6260` | fd-backed |

## PROC (`-5`): sin referencia al proceso

Attach `0xe7ec0`:

```
pid = kn[0x30]
p = pfind(pid)                       ; 0xea40
p_cansignal(curthread, p)            ; 0x391a80
kn[0x60] = p                         ; kn_hook = proc
kn_status |= 0x20
knlist_add(&p->p_klist, kn, 0)       ; p+0x9b0
```

Detach `0xe80f0` quita el knote de `p->p_klist` y limpia `kn[0x60]`. No hay
`proc_hold`/`proc_rele` en el knote; la seguridad depende de que `exit1` limpie
la lista.

**Verificado:** `sys_exit` → `0x205390` (`exit1`) llama:

- `0xe6cc0` (`knlist_clear`) en `0x205f81`, con el knlist del proceso;
- `0xe6c90` (`knlist_destroy`) en `0x2061ea`.

`knlist_clear` recorre la lista y desconecta cada knote antes de liberar el
`proc`. **PROC cerrado.**

## AIO (`-3`): objeto en `kn+0x60`

Attach `0x21f00`:

```
if (kn_status & 0x2000) {
    obj = kn[0x58]
    kn[0x60] = obj
    knlist_add(obj + 0x70, kn, 0)
}
```

Detach `0x21f40` hace `knlist_remove(obj + 0x70, kn, 0)`. El path de completado
llama `knlist_clear(obj+0x70, ...)` en `0x21cf5` y `0x21d65` antes del `free`
en `0x211880`. **AIO cerrado.**

## Filtros custom de Sony

Identificados por strings de build:

- idx 17: `sys/internal/modules/sdma/sdma.c` (DMA de Sony), fd-backed.
- idx 21: `sys/internal/modules/dbggc/dbggc.c` (GC de debug), fd-backed.
- idx 22: `sys/freebsd/sys/kern/orbis_cpumode.c`.
- idx 18: REGMGR (strings `[REGMGR]`).

Comportamiento:

- Los fd-backed (12, 17, 20, 21) llaman `knlist_add` (`0xe6a00`) y su detach
  llama `knlist_remove` (`0xe6a80`).
- **SDMA (idx 17)** usa un **knlist global** en `0x204eb8f`, no una lista por
  objeto. El attach valida el objeto en `kn+0x60`, pero la función de evento
  (`0x5cfef0`) usa solo estado del knote (`kn+0x30`, `kn+0x58`, `kn+0x40`), no
  el puntero al objeto. Un objeto liberado deja `kn+0x60` obsoleto, pero el
  evento no lo desreferencia.
- **idx 13** también usa un knlist global (`rip+0x1ef5efb`).

No se encontró un patrón “free mientras está enlazado” por objeto en los pares
custom inspeccionados.

## poll/select selfd (clase CVE-2026-45251) — probado, negativo

Test de un solo hilo (`poll-late`, p50): socketpair, helper `thr_new` en
`RTP_PRIO_IDLE` cierra `rfd`, el principal se bloquea inmediatamente en
`poll(209)` con timeout de 500 ms.

```
poll-late post-thr rv=0 e=0
poll-late post-poll rv=1 e=0 revents=2097153   # 0x200001 -> revents=0x20
poll-late done {"iter":1,"poll":1,"thr":1}
```

`revents=0x20` es **POLLNVAL**: el close cayó dentro de la ventana del poll y
el kernel devolvió el resultado de fd inválido sin crash. El manejo de
`selfd`/`seldrain` está presente en 14.04. `select` devolvió `EINVAL` por el
ABI del harness (tamaño del fd_set), no por el kernel. **Cerrado.**

## Estado

- PROC: **cerrado** (`exit1` limpia/destruye el knlist del proceso).
- AIO: **cerrado** (el completado limpia `obj+0x70` antes del free).
- Custom: **SDMA/dbggc/cpumode/REGMGR identificados**; globales o fd-backed; sin
  dangle por objeto en los pares inspeccionados.
- `poll`/`select` + `close`: **cerrado** (POLLNVAL, sin UAF).
- La lane de filtros kqueue está **agotada** para la forma free-while-linked
  con la evidencia actual.
