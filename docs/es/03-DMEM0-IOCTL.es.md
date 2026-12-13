# 03 — `/dev/dmem0` ioctl: la única superficie viva

Estado: **alcanzable y decodificada offline; sin primitivo de CPU.** El único
comando que quedaba, `0x80188008`, se resolvió y **no es un primitivo**.

## Por qué existe esta lane

Notas anteriores declararon `/dev` cerrado en 14.04 basándose en `read()` y
`mmap()`. Nunca se probaron `open()` ni `ioctl()`. En hardware:

```
AG probe cap  /dev/dmem0 size=0 open=rw rd=e1  rw=e1
AG probe cap  /dev/dce   size=0 open=rw rd=e13 rw=e13
```

`open=rw` solo se imprime cuando el open `O_RDWR` devolvió un fd válido; `rd=`/
`rw=` son los errnos de **mmap**, no de open/read. Así que `dmem0` y `dce`
abren, y solo `mmap` se rechaza.

El gate es una **denylist**, no una allowlist:

```
d_open 0xffffffffca90c280:
  if (0xffffffffcaa3b6f0(cred)) return EPERM;
  return 0xffffffffcaa3b730(cred) != 0;

d_ioctl 0xffffffffca90c320:
  call 0x3b36f0; si set → EPERM
  call 0x3b3730; si set → continuar
  tercer gate 0x2843b7: 0x3b3270(cred) o proc->[0x8a4] == índice del dispositivo
```

Un proceso de contenido WebKit no cumple ninguno de los dos predicados, así
que el dispatch se ejecuta. `mmap` además comprueba gate3 (`0x3b35c0`) y
devuelve `EPERM`; el path de ioctl no llama a gate3. Esa es la asimetría.

## Mapa de comandos (offsets de fichero)

Dispatch por búsqueda binaria sobre `cmd`:

| Comando | Ruta | Forma |
|---|---|---|
| `0xc0208003` | `0x28442c` | tabla 1 |
| `0xc0288000..1b` | `0x284451` → T1 `0x7c2f5c` | casi todos `EINVAL`; vivos `0`, `0xf`, `0x10`, `0x1a`, `0x1b` |
| `0xc018800c..f` | `0x2844e3` → T2 `0x7c2f4c` | 4 objetivos vivos |
| `0x2000800b` | `0x2848ab` | recorre una lista global de regiones en pasos de `0x4000` |
| `0x4008800a` | `0x284989` | path por instancia |
| `0x80108002`, `0x80108015` | `0x2847e9` | comprueba índice de región / rango de dirección |
| `0x80108017` | `0x2849c0` → `0x3781d0` | `(addr=[data], mode=[data+8], prot=[data+0xc])` |
| `0x80188008` | `0x284548` | alineación 16 KB, offset ∈ `[0x1000000000,0xfc00000000)`, size alineado, mode 0..2, luego `call [[0x1a5a170]+0x30]` (GC `vm.c`) |
| `0xc010801a` | `0x2845f8` | requiere `proc->[0x440]&1`; qword de usuario & máscara = 0 |
| `0xc0208016` | `0x284729` → `0x279f90` | `(2, data, data[8], data[0x10], data+0x18)` |
| `0xc0388014` | `0x28479d` → `0x284e71` | |
| `0xc0408013` | `0x2847bf` → `0x3781a0` | `(data+0x20, data, data[8], data[0x10], data[0x18], data[0x1c])` |
| `0x80288012` | `0x2845dc` → `0x2849e2` → `0x279890` | |
| `0xc028801b/1c` | `0x2844a9` / `0x2844bd` | `0x284f79` / `0x284f83` |

Dos tablas de saltos, decodificadas con `target = table_base + rel` (el código
hace `add rax, rcx`):

- T1 `0x7c2f5c`, 28 entradas, `cmd = 0xc0288000 + i`.
- T2 `0x7c2f4c`, 4 entradas, `cmd = 0xc018800c + i`.

## Clasificación de handlers (offline, 2026-12-13)

| Ruta | Entrada | Efecto | Veredicto |
|---|---|---|---|
| `0xc0288000` | `0x28487e` | lee `data[0]`, chequeo de rango, salta a `0x284e97`/`0x2850da` | query/map de rango dmem, scoped |
| `0xc028800f`, `0xc028801a/b` | `0x28446a` | gate de credencial `0x3b3270`, rango de comando | op dmem privilegiada, scoped |
| `0xc0288010` | `0x284e97` → `0x285073`/`0x2850f8` → `0x277800` | VA de usuario en `[0x1000000000,0x2000000000)` o fija `0x2000000000`; inserta el rango en el objeto dmem | lo más parecido a un map; sin respaldo de páginas elegidas |
| `0xc018800c` | `0x2844f3` | llama vtable GC `+0x38` (`0x1a5a170`) | ventana GC |
| `0xc018800d/e/f` | `0x284c59` / `0x2794c0` / `0x2822a0` | gate de credencial, árbol RB por dispositivo, map/unmap | scoped |
| `0xc0208016` | `0x284729` → `0x279f90` | inserción en árbol RB / map de rango, clamp a `0x5000000000` | sin copia |
| `0x80288012` | `0x2849e2` → `0x279890` | map/alloc por dispositivo, gates de modo | sin copia |
| `0xc0388014` | `0x284e71` → `0x378970` | lookup id/nombre; copia un nombre de `0x20` bytes al buffer de usuario | leak de metadata, no memoria arbitraria |
| `0x80108002/15` | `0x2847e9` | chequeo de índice/región, devuelve 0 | sin mapping |
| `0x80108017` | `0x2849c0` → `0x3781d0` | page-backing para un objeto existente | requiere páginas ya en el objeto |
| `0x80188008` | `0x284548` → `0x4d0ac0` | tabla de ventanas GC | sin efecto de memoria CPU |
| `0xc010801a` | `0x2845f8` | requiere `proc->[0x440]&1`, tabla por dispositivo | privilegiada, scoped |
| `0x2000800b` | `0x2848ab` | flush de TLB (`invlpg`) sobre un rango global | sin primitivo |
| `0xc0408013` | `0x2847bf` → `0x377f90` | inserta un objeto nuevo sin páginas | sin physmap |
| `0x4008800a` | `0x284989` | query/rama global | sin mapping |

**Conclusión:** ningún comando decodificado hace `copyin`, `copyout` o `memcpy`
con una dirección de kernel controlada por el usuario, ni inserta páginas
físicas elegidas. Todo es gestión del objeto dmem del caller, ventanas GC,
árboles de rango, lookup de nombre o TLB. **La lane `dmem0` está cerrada para
kread/kwrite de CPU con la evidencia actual.**

El único hilo que queda es `0xc0288010` con una VA de usuario en
`[0x1000000000, 0x2000000000)`: inserta ese rango en el objeto dmem vía
`0x277800`. Solo sería primitivo si las páginas del objeto se pudieran respaldar
con esa VA, cosa que esta auditoría no encontró.

## Los dos helpers de map

`0x3781a0` es un shim: retargetea `(a,b,c,d,e,f)` a
`0x377f90(curthread->td_proc, a, b, c, d, e, 0x33)`.

`0x377f90` es un wrapper de `vm_map_insert`:

```
r13 = proc; r14d = mode; r12 = ptr a length; rcx = *[rdx]
requiere r14d <= 0xa
requiere (*[rdx] & 0x1fffff) == 0          ; 2 MB alineado
malloc(0x102)                             ; M_TEMP
0x43fc10(obj+0xd, name, 0x20)
0x1fbe30(proc->vm_map, ..., 9)            ; vm_map_insert
0x3034b0(map, start, start+len, obj)
0x2ff640(map, start, start+len, 0xb)
escribe *[r14] = start ; *[r12] = len
```

`0x3781d0` es el helper de page-backing:

```
requiere mode <= 0xa ; (prot & 0xffffffcc) == 0 ; mode==0xa ⇒ (prot & 0x22)==0
vm_map_lookup(proc->vm_map, addr, &entry)
requiere object type == 9 (dmem) en entry->object
0x3787f0 / 0x378840 / 0x378890
```

Ninguno toma una longitud de copia del usuario; ambos trabajan en objetos de
2 MB. Es la forma natural de una API dmem, no un bug de memcpy.

## Por qué `0xc0408013` no es un physmap

`0x377f90` valida `mode <= 0xa`, alineación de 2 MB y una máscara de flags,
rechaza allocaciones accesibles por GPU con `disable_razor`, asigna un objeto
nuevo de `0x102`, copia el nombre y llama `vm_map_insert`. El objeto insertado
es **nuevo y sin lista de páginas**. El helper `0x3781d0` recorre `obj->pages`
(`[rbx+0x58]`) y cablea páginas que ya están en el objeto. Un objeto nuevo no
tiene ninguna, así que `0xc0408013` + `0x80108017` no pueden fabricar páginas
desde un offset físico. **No hay physmap de este par.**

## Traductor direct-map `0x278f80` (nuevo)

```
0x278f80(phys, len, flag):
  para cada base de ventana W en {P1,P2,P3,P4} (globales BSS):
      si W <= phys < W + size_W:
          return 0x278320(dev, proc, (phys - W) + VA_BASE, len, flag)
VA_BASE ∈ { 0x2000000000, 0x2500000000, 0x2600000000, 0x3000000000 }
```

Hay cuatro **ventanas físicas**, cada una con su base VA direct-map. `0x278320`
solo actúa sobre entradas de `vm_map` cuyo `entry->object` es el objeto dmem
del propio caller (`0x276030(proc, dmem_table + dev*0x1e0, 0)`). Un objeto
ajeno o ausente termina el recorrido con `ENOENT` (r13d=2) — el resultado
`q17=e2`.

## `0x80188008` — resuelto en el dump (no es primitivo)

El desensamblado de `0x284548` muestra el layout del buffer:

| Campo | Significado | Validación |
|---|---|---|
| `[0x00] u64` | `offset` (VA de kernel) | 16 KB alineado; `(offset - 0x1000000000) >> 34 ≤ 0x3a` |
| `[0x08] u64` | `size` | no negativo; 16 KB alineado; `offset + size ≤ 0xfc00000000` |
| `[0x10] u32` | `mode` | 0..2 |

Luego `call [[0x1a5a170]+0x30]`.

El global es `0x1a5a170` (**no** `0x1a21b70`, que está a cero); su valor es
`0xffffffffcc144220`. `+0x30` es `0xffffffffcab5f480` (file `0x4d7480`), un
thunk a `0x4d0ac0` en `sys/internal/modules/gc/vm.c`.

`0x4d0ac0`:

- valida `edi` (`mode+1`) ≤ 3;
- calcula índices de página 4 KB desde `offset`/`size`;
- toma locks (`0xa3840`, `0x379420`, `0x3795c0`);
- escribe la página inicial/final en las tablas globales GC `+0x14b0` y
  `+0x14c0`, más dos arrays indexados por modo;
- desbloquea y devuelve 0.

No llama `vm_map_insert`, `pmap`, `copyin`, `copyout` ni `memcpy`, y no escribe
el buffer de usuario. Es un **configurador de tabla de ventanas GC**, no un
primitivo de physmap/kread.

Un buffer a cero falla el chequeo de región antes de la vtable; `offset = 1`
falla la alineación de 16 KB. La nota pública de “2 MB / cero llega a la vtable
/ global a cero” no es correcta para este build.

**Veredicto:** `0x80188008` no es un primitivo de CPU. Programa una tabla de
ventanas GC; si la GPU puede acceder a ese rango es un efecto lateral aparte,
no caracterizado. La lane `dmem0` queda cerrada para kread/kwrite de CPU salvo
que aparezca otro comando.

## GC/GPU (negativo)

`0x80188008` y `0xc018800c` escriben tablas de ventanas GC, pero ningún
consumidor es alcanzable desde el browser:

- `/dev/gbase` (GPU base) no se puede abrir desde WebKit (`EBADF`).
- `dmem0 mmap` da `EPERM`; la ventana direct-map no se puede mapear.
- `0x277800`/`0x2f74f0` operan sobre el objeto dmem del caller, no sobre un ring
  de comandos GPU.

El efecto de ventana GC no es kread/kwrite de CPU y no tiene path de submission
GPU alcanzable desde el browser.
