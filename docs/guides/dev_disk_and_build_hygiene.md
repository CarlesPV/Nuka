# Guia Manual de Higiene de Disco, WSL2, Docker y Compilacion Rust (Nuka v5.4.0)

**Version:** 1.0 (Nuka v5.4.0)
**Audiencia:** Desarrollador local en Windows 11 24H2+ con WSL2 `Ubuntu 26.04 LTS` y Docker Desktop
**Licencia de este documento:** `PolyForm Noncommercial 1.0.0` (documentacion tecnica; ver `LICENSE` y `NOTICE`)

> **Aviso importante:** Ninguno de los comandos destructivos o de nivel de host de esta guia se ejecuta de forma automatica desde CI, `justfile` ni agentes de IA. Ejecutalos manualmente solo tras verificar que no hay contenedores, compilaciones o trabajos en curso que necesiten esos datos.

---

## 1. Limpieza de Docker Desktop (`docker_data.vhdx`)

Antes de borrar nada, revisa cuanto espacio ocupa cada categoria:

```powershell
docker system df
```

### 1.1 Limpieza segura sin tocar volumenes nombrados (recomendada primero)
Elimina contenedores detenidos, imagenes sin uso, redes huerfanas y cache de compilacion sin borrar volumenes con estado:

```powershell
docker builder prune -a
docker system prune -a
```

### 1.2 Limpieza completa incluyendo volumenes sin uso (precaucion)
Ejecuta `--volumes` **unicamente** si sabes que no hay volumenes valiosos pertenecientes a contenedores detenidos:

```powershell
docker system prune -a --volumes
```

> **Advertencia (`ntfy_state`):** Si el servicio opcional `ntfy` (`docker-compose.yml`, perfil `byo-push`) esta detenido, `docker system prune -a --volumes` **borrara tambien el volumen nombrado `ntfy_state`** (que almacena `/var/lib/ntfy/user.db`). Si necesitas conservarlo, usa la seccion 1.1 sin `--volumes` o respalda antes el volumen.

---

## 2. Compactacion de discos virtuales VHDX (Docker Desktop y WSL2)

Borrar ficheros dentro de Docker o Linux no devuelve automaticamente el espacio al disco NTFS de Windows; el archivo `.vhdx` sigue ocupando el maximo alcanzado hasta compactarlo.

### Paso 1: Cerrar Docker Desktop y apagar WSL2
1. Cierra Docker Desktop desde el icono de la bandeja del sistema (*Quit Docker Desktop*).
2. Desde PowerShell (como Administrador), deten todas las distribuciones WSL2:

```powershell
wsl --shutdown
wsl -l -v
```

Confirma que todas las distribuciones (`Ubuntu-26.04`, `docker-desktop`, etc.) aparecen en estado `Stopped`.

### Paso 2: Localizar los ficheros `.vhdx`
Rutas tipicas:
- Docker Desktop: `%LOCALAPPDATA%\Docker\wsl\disk\docker_data.vhdx`
- WSL2 Ubuntu: busca `ext4.vhdx` bajo `%LOCALAPPDATA%\Packages\CanonicalGroupLimited...\LocalState\` o `%LOCALAPPDATA%\wsl\`

```powershell
Get-ChildItem -Path "$env:LOCALAPPDATA\Docker\wsl" -Recurse -Filter "*.vhdx" -ErrorAction SilentlyContinue | Select-Object FullName, @{N='GB';E={[math]::Round($_.Length/1GB,2)}}
```

### Paso 3A: Compactar con `Optimize-VHD` (si tienes el modulo Hyper-V de PowerShell)
Requiere PowerShell como Administrador en Windows 11 Pro/Enterprise con la caracteristica Hyper-V Management Tools instalada:

```powershell
Optimize-VHD -Path "$env:LOCALAPPDATA\Docker\wsl\disk\docker_data.vhdx" -Mode Full
# Opcional: repite con la ruta real del ext4.vhdx de Ubuntu-26.04
# Optimize-VHD -Path "<RUTA_A_TU_EXT4>\ext4.vhdx" -Mode Full
```

### Paso 3B: Alternativa oficial con `diskpart` (Windows 11 Home o sin Hyper-V RSAT)
Si PowerShell indica que `Optimize-VHD` no existe, abre `cmd` o PowerShell como Administrador y ejecuta:

```text
diskpart
select vdisk file="C:\Users\<TU_USUARIO>\AppData\Local\Docker\wsl\disk\docker_data.vhdx"
attach vdisk readonly
compact vdisk
detach vdisk
exit
```

Repite el mismo bloque apuntando a `ext4.vhdx` de WSL2 si tambien deseas compactar el disco de `Ubuntu-26.04`.

---

## 3. Configuracion de `%USERPROFILE%\.wslconfig` y discos sparse

Para limitar la RAM maxima consumida por WSL2 y habilitar la liberacion gradual de memoria y soporte experimental de discos dispersos (*sparse*), crea o edita `%USERPROFILE%\.wslconfig` (ajusta `memory` segun los 32 GB del equipo y tus perfiles excluyentes):

```ini
[wsl2]
memory=16GB
swap=4GB

[experimental]
autoMemoryReclaim=gradual
sparseVhd=true
```

Aplica el cambio con `wsl --shutdown` la proxima vez que reinicies WSL2.

Para activar el modo *sparse* en una distribucion WSL2 ya existente (por ejemplo `Ubuntu-26.04`):

```powershell
wsl --shutdown
wsl --manage Ubuntu-26.04 --set-sparse true
```

> **Aviso tecnico:** El efecto real de `sparseVhd=true` sobre el disco gestionado por Docker Desktop (`docker_data.vhdx`) no esta garantizado ni verificado en todas las versiones de Docker Desktop; manten la compactacion manual de la seccion 2 como procedimiento fiable cuando `docker_data.vhdx` crezca en exceso.

---

## 4. Higiene de `target/` en Rust y `CARGO_TARGET_DIR` en WSL2

### 4.1 Evitar un `./target/` duplicado sobre NTFS (`/mnt/c/...`)
`justfile` ya apunta `CARGO_TARGET_DIR` a `$HOME/.cache/nuka-target` (ext4 nativo de WSL2) y activa `sccache` con `CARGO_INCREMENTAL=0`. Sin embargo, cualquier llamada directa a `cargo ...` fuera de `just` crea un segundo `./target/` dentro del repositorio sobre `/mnt/c/...` (mas lento y con decenas de GB redundantes).

Anade estas lineas a `~/.bashrc` dentro de WSL2 `Ubuntu-26.04`:

```bash
export CARGO_TARGET_DIR="$HOME/.cache/nuka-target"
export RUSTC_WRAPPER="sccache"
export CARGO_INCREMENTAL=0
```

Recarga la shell (`source ~/.bashrc`). Si ya tienes un `./target/` antiguo en la raiz del repositorio de Windows, puedes eliminarlo manualmente (desde PowerShell o WSL2) una vez confirmes que trabajas con `$HOME/.cache/nuka-target`:

```powershell
# Solo cuando no haya ningun build activo y hayas configurado CARGO_TARGET_DIR en WSL2
Remove-Item -Recurse -Force .\target
```

### 4.2 Limpieza periodica con `cargo-sweep`
Para podar artefactos obsoletos de compilaciones anteriores sin perder la cache reciente:

```bash
# Instalar una sola vez (herramienta solo dev, fuera del workspace/SBOM):
cargo install cargo-sweep --locked

# Podar artefactos no usados en los ultimos 14 dias dentro de CARGO_TARGET_DIR:
cargo sweep --time 14
```

> **Nota sobre `cargo-sweep`:** Solo elimina ficheros con antiguedad superior al plazo indicado (por ejemplo 14 dias), por lo que no libera artefactos creados en la misma semana. Ademas, verifica siempre su salida con `--dry-run` sobre el layout `target/debug/build/` de `rustc 1.100.1` antes de confiar en el como unica medida de limpieza.

### 4.3 Limpieza tras sesiones de QA (`llvm-cov`, `fuzz`, `mutants`)
Los artefactos de cobertura, fuzzing y mutation testing crecen rapidamente y se pueden borrar al cerrar una sesion de calidad:

```bash
# Cobertura LLVM (equivale a `rm -rf "${CARGO_TARGET_DIR}/llvm-cov-target"`):
just clean-cov

# Target separado de cargo-fuzz (ver justfile ci-nightly):
rm -rf "$HOME/.cache/nuka-fuzz-target"

# Salidas de cargo-mutants (si existen en la raiz):
rm -rf mutants.out mutants.out.old
```

---

## 5. Notas diferidas para F1B/F2 (`docker-compose.yml` y actualizacion de digests)

Los siguientes puntos quedan documentados para su verificacion en vivo con Docker Desktop cuando los servicios BYO entren en uso real (F1B/F2):

- **`healthcheck` de `ntfy`:** Verificar que utilidades de red/TLS incluye la imagen fijada (`binwiederhier/ntfy:v2.39.0`) y validar el endpoint HTTPS `:2586` contra la CA privada montada sin usar `--insecure` injustificadamente.
- **`healthcheck` y `user:` de `valkey`:** Con `users.acl` deshabilitando `default`, definir un usuario ACL de solo lectura/minimo privilegio (`user healthcheck on nopass resetkeys -@all +ping` dentro de la red `internal: true`) y probar `user: "999:999"` con `cap_drop: ALL`, `read_only: true` y permisos de `./secrets/valkey/users.acl`.
- **`user:` de `ntfy`:** Verificar propiedad UID/GID del volumen `ntfy_state` y permisos `0600` de `./secrets/ntfy/certs/ntfy.key` antes de fijar un UID no-root.
- **`/etc/searxng`:** Comprobar en vivo si `pack-search` requiere montar `./secrets/searxng/settings.yml:ro` (por ejemplo para habilitar `format=json`) en lugar de depender de la plantilla generada en `tmpfs`.
- **Propuesta futura (sin activar aun) de actualizacion de digests:** Configurar Dependabot o Renovate limitado a `docker-compose.yml` y `.github/workflows/` con ventana minima de espera (`cooldown >= 7 days`, alineada con `.cargo/config.toml`) para renovar digests `sha256` sin interferir con `deny.toml` ni `uv.lock`.
