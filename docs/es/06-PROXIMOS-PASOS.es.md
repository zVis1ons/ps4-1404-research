# 06 — Próximos pasos

Orden de prioridad. Cada paso tiene una condición de parada para no gastar
cargas de consola en vano.

## P0 — Reproducir los dos probes seguros (una carga cada uno)

**Estado 2026-12-13: ambos pasaron en nuestra unidad.** Guardar el
procedimiento como regresión.

Artefactos: `probe/probe-dce.html`, casos `dmem-ioctl` y `dce-ctx`.

1. Reiniciar la consola para limpiar cualquier WebProcess colgado.
2. Abrir `probe-dce.html`, ejecutar **dmem-ioctl** solo.
   - Pasa: `bad=e22 q2=0x0 q15=0x0 q17=e2`.
   - Falla: `bad` es `e25` (ENOTTY) o el open falla → el dump y el kernel live
     difieren; parar y revisar offsets.
3. Reiniciar el navegador, ejecutar **dce-ctx**.
   - Pasa: `q0=e22 d0=e22 bi=e22 bm=e22 new=0x0 … dup=e16 d1=0x0 d2=e22
     r1=0x0 d3=0x0`.
   - **Parar si `d2=0x0`** (doble free) o si la página se cuelga justo después
     de `new`. Anotar el último tag `dcectx`.
4. Guardar `out=` del `new`. Si parece un puntero de kernel (`0xffff…`), es un
   **infoleak**; guardar los bytes exactos.

## P1 — Verificar el mapa dmem en nuestro dump

Offline, solo lectura:

- Confirmar `d_ioctl` en `0xffffffffca90c320` y sus gates
  (`0x3b36f0`, `0x3b3730`, `0x3b3270`).
- Re-derivar T1 `0x7c2f5c` y T2 `0x7c2f4c` con `target = table_base + rel`.
- Confirmar `0x377f90` / `0x3781d0` / `0x278f80` y las cuatro bases VA.
- Escribir los valores esperados de `q2/q15/q17` y compararlos con hardware.

## P2 — `0x80188008`: resuelto, no ejecutar

El desensamblado de `0x284548` y la vtable resuelta muestran:

- `[data+0x00]` = `offset`: 16 KB alineado, VA de kernel en
  `[0x1000000000, 0xfc00000000)`.
- `[data+0x08]` = `size`: 16 KB alineado, no negativo, `offset+size ≤
  0xfc00000000`.
- `[data+0x10]` = `mode`: 0..2.
- `call [[0x1a5a170]+0x30]` = `0x4d7480` → `0x4d0ac0` en `gc/vm.c`.

`0x4d0ac0` calcula índices de página, toma locks, escribe las tablas de ventanas
GC (`+0x14b0`/`+0x14c0`) y desbloquea. No llama `vm_map`, `pmap`, `copyin`,
`copyout` ni `memcpy`, y no escribe el buffer de usuario.

Un buffer a cero falla el chequeo de región antes de la vtable; `offset = 1`
falla la alineación de 16 KB. El test de reconocimiento es innecesario. **No
disparar un offset válido.**

## P3 — Re-auditar los comandos dmem restantes: hecho (negativo)

Todos los paths están desensamblados y clasificados en `03-DMEM0-IOCTL.es.md`:

- gestión de rangos/árbol sobre el objeto dmem del caller (`0xc0208016`,
  `0x80288012`, `0xc018800d/e/f`, `0xc0288000`, `0xc0288010`);
- escrituras de tabla de ventanas GC (`0x80188008`, `0xc018800c`);
- lookup id/nombre con copia fija de `0x20` bytes (`0xc0388014`);
- flush de TLB con `invlpg` (`0x2000800b`);
- creación de objeto sin páginas (`0xc0408013`) y page-backing para un objeto
  existente (`0x80108017`).

Ningún comando decodificado hace `copyin`, `copyout` o `memcpy` con una
dirección de kernel controlada por el usuario, ni inserta páginas físicas
elegidas. **La lane dmem0 está cerrada para kread/kwrite de CPU.**

El único hilo que queda es `0xc0288010` + `0x277800`: una VA de usuario en
`[0x1000000000, 0x2000000000)` se inserta en el objeto dmem del caller. Solo
importa si las páginas del objeto se pueden respaldar con esa VA.

## P4 — Lifetime no-device / GC / CVE: búsqueda estática agotada

0. **Filtros kqueue** (`09-FILTROS-KQUEUE.es.md`): tabla mapeada en
   `0x1a31150`; PROC y AIO cerrados; custom globales/fd-backed sin dangle por
   objeto. **Agotado.** `poll`/`select` vs `close` (`poll-late`, p50) probado:
   el close cae dentro del poll y el kernel devuelve POLLNVAL sin crash;
   **cerrado**.
1. **Candidatos no-device**: `jitshm` es leak, `physhm` tiene gate de
   credencial + stubs de panic, `uipc` y `aio2` limpios.
2. **GC/GPU**: sin consumidor alcanzable. `gbase` no abre, `dmem0 mmap` es
   `EPERM`, y la escritura de ventana GC no tiene path de submission GPU.
3. **Replay de CVE** (`10-CVE-REPLAY.es.md`): CVE-2020-7457 parcheado;
   `netcontrol` necesita cambio real de credencial y el namespace de eventos
   está agotado; los SA de 2026 están bloqueados o ausentes.
4. **`0xc0288010` + `0x277800`**: object-scoped; sin respaldo de páginas
   elegido por el atacante.

**Conclusión:** un port a 14.04 necesita un bug de kernel genuinamente nuevo
(con trigger nuevo) o una entrada privilegiada (BD-J). El espacio de replay/
re-target está agotado con la evidencia actual.

## P5 — HEN (solo después de un primitivo de kernel)

`hen1404.bin` (515.328 B, SHA-256 `345f5598…e4d46`) está compilado y verificado
estáticamente, pero el path 14.04 **no se ha ejecutado en hardware** según el
documento de estado público. La tabla de patches es 15/15 y los hook sites HEN
2/2 contra el dump. Este path no sustituye la etapa de RIP de kernel que falta.

## No hacer

- No repetir el race `close`+`kevent`. La lane cdev está cerrada (105 cdevsw,
  solo `apm`, y `apm d_close` es stub). El cuelgue observado es el techo de
  memoria del WebProcess, no un panic.
- No disparar `0x80188008` con un offset válido (16 KB alineado, en rango);
  programa una ventana GC, no un primitivo.
- No repetir CVE-2020-7457 ni el ucred triple-free de `netcontrol`; están
  parcheados o requieren cambio de credencial a uid=1.
- No sustituir `hen1402_184.bin` en 14.04.
- No usar el reload de la página tras un fallo; cerrar el navegador.
- No aceptar actualizaciones de firmware en ninguna consola.

## Matriz de pruebas

| Test | Artefacto | ¿Seguro? | Esperado |
|---|---|---|---|
| dispatch dmem | `dmem-ioctl` | sí | `bad=e22 q2=0x0 q15=0x0 q17=e2` |
| ciclo dce ctx | `dce-ctx` | sí | secuencia p15 limpia |
| `0x80188008` | dump + disasm | n/a | resuelto a setter GC; no primitivo |
| comandos dmem restantes | dump + disasm | sí | hecho: scoped; sin copia/page insert |
| poll/select vs close | `poll-late` | sí | POLLNVAL, sin crash (p50) |
| RIP de kernel | — | no disponible | — |
