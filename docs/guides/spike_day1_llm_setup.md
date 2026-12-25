# Guia Operativa: Spike Dia 1 LLM / SSM Canary (`blk-d2c59e`)

**Version:** 1.0 (Nuka v5.4.0 - Fase F0, Spike Dia 1)
**Audiencia:** Desarrollador unico y agentes de IA en Google Antigravity (`AGENTS.md`)
**Licencia de este documento:** `PolyForm Noncommercial 1.0.0` (ver `LICENSE` y `NOTICE`)
**Referencias canonicas:** `scripts/spike_day1_llm.sh`, `config/llama_presets.ini`, `models.lock.json`, `scripts/verify_models_lock.py`, `docs/codebase/SPIKE_LOG.md`

---

## 1. Objetivo y las 4 puertas bloqueantes del Spike Dia 1

Esta guia describe paso a paso como instalar `llama-server`, preparar los pesos GGUF, generar la clave efimera mediante archivo protegido, ejecutar el probe reproducible `scripts/spike_day1_llm.sh` y cerrar oficialmente el bloqueador **`blk-d2c59e`** (`Day-1 Spike live LLM/SSM canary run pending`).

El Spike Dia 1 valida empiricamente las **4 puertas bloqueantes** del stack de inferencia local en Nuka v5.4.0:

1. **Pico de VRAM (`<= 5.2 GB`):** Medicion de memoria de GPU con `[qwen3.5-4b]` (`Qwen3.5-4B-Q4_K_M.gguf` + `mmproj-Qwen3.5-4B-Q8_0.gguf`, `cache-type-k = q8_0`, `cache-type-v = q8_0`) a `ctx-size = 4096` (suelo obligatorio) y prueba opcional a `-c 8192` para comprobar margen real con cliente Flutter y navegador abiertos.
2. **Contrato HTTP `POST /slots/0?action=erase` y test de fuga SSM / *Gated DeltaNet*:** Verifica que variante acepta `llama-server` en Router Mode (`?model=<id>`, cuerpo JSON `{"model": ...}` o sin parametro) y si el estado recurrente de `Qwen3.5-4B` (`llama_memory_recurrent` / *Gated DeltaNet*) queda borrado por completo tras `action=erase`. Si un codigo canario aleatorio se filtra en el turno posterior o ninguna variante devuelve HTTP 200, se dispara el fallback formal a **`[gemma4-e4b-alt]`** (`Gemma 4 E4B IQ4_XS`, atencion pura `Apache-2.0`).
3. **Toggle `chat_template_kwargs.enable_thinking` y limpieza de `<think>...</think>`:** Comprueba que `enable_thinking: true | false` alterna el razonamiento por peticion bajo `reasoning-budget = 1024` y `reasoning-format = deepseek` (sin intercambios de VRAM ni reinicios), y que el parser elimina el 100 % de los bloques `<think>...</think>` antes de persistencia o UI.
4. **Extraccion y auditoria SHA-256 de la plantilla Jinja embebida:** Extrae `tokenizer.chat_template` del fichero GGUF a `models/templates/qwen35_audited.jinja`, verifica manualmente que no contiene inyecciones ni macros sospechosas y fija su digest SHA-256 en `models.lock.json`.

> **Nota sobre la politica de ejecucion local:** El Spike Dia 1 debe ejecutarse siempre en hardware local (no en Colab ni APIs cloud), tal como establece `docs/guides/google_ai_pro_workflow.md` seccion 2.2.

---

## 2. Prerrequisitos segun hardware (dos rutas exactas)

### 2.1 Ruta A: `dev-laptop-8845hs` (AMD Radeon 780M en Windows 11 `24H2+` + WSL2 `Ubuntu 26.04 LTS`)

En el portatil con APU AMD Ryzen 7 8845HS (32 GB DDR5 unificados), el backend de Nuka y los scripts corren dentro de WSL2 `Ubuntu 26.04 LTS`, mientras que `llama-server` se ejecuta **nativo en Windows 11 con backend Vulkan** para aprovechar la iGPU Radeon 780M.

1. **Verificar `.wslconfig` con `networkingMode=mirrored`:**
   Asegurate de que `%USERPROFILE%\.wslconfig` en Windows contiene:
   ```ini
   [wsl2]
   networkingMode=mirrored
   ```
   Si has creado o editado `.wslconfig`, aplica el cambio desde PowerShell:
   ```powershell
   wsl --shutdown
   ```
   Con `networkingMode=mirrored`, los procesos dentro de WSL2 alcanzan directamente el puerto `127.0.0.1:8080` expuesto por `llama-server.exe` en Windows.

2. **Instalar `llama-server` nativo Windows (Vulkan):**
   - Descarga el release oficial de `llama.cpp` compilado para Windows x64 con Vulkan (`llama-<tag>-bin-win-vulkan-x64.zip`).
   - Descomprimelo en una carpeta fuera del repositorio, por ejemplo `C:\Tools\llama.cpp\`.
   - Comprueba la version y guarda el tag/commit exacto (lo anotaras en `models.lock.json` en la seccion 3):
     ```powershell
     C:\Tools\llama.cpp\llama-server.exe --version
     ```

3. **Ajuste anti-TDR para iGPU 780M (`ubatch-size = 512`):**
   En `config/llama_presets.ini` ya existe la linea comentada dentro de `[qwen3.5-4b]`:
   ```ini
   ; Optional dev-laptop-8845hs Vulkan anti-TDR tuning (uncomment on iGPU 780M):
   ; ubatch-size = 512
   ```
   Descomentala (`ubatch-size = 512`) antes de ejecutar en la Radeon 780M para evitar timeouts de controlador grafico (TDR) durante prefill largos.

4. **Limitacion honesta de telemetria en Vulkan:**
   En Ruta A no hay `nvidia-smi` disponible dentro de WSL2, por lo que `scripts/spike_day1_llm.sh` registrara `vram_baseline_mib: null`, `vram_after_seed_mib: null` y `vram_peak_final_mib: null`.
   - La **medicion autoritativa de pico VRAM (`<= 5.2 GB`)** debe realizarse en **Ruta B (CUDA)** o registrarse de forma orientativa desde el Administrador de Tareas de Windows (pestana Rendimiento -> GPU -> Memoria de GPU compartida/dedicada) o herramientas ROCm en Linux.
   - En cambio, las otras 3 puertas bloqueantes (**contrato `POST /slots/0?action=erase`, fuga SSM canary bleed, toggle `enable_thinking` + strip `<think>` y auditoria Jinja SHA-256**) **si se validan al 100 % en `dev-laptop-8845hs`**.

### 2.2 Ruta B: `dev-win-rtx3060ti` (8 GB VRAM en WSL2 `Ubuntu 26.04 LTS` con CUDA)

En el sobremesa con NVIDIA RTX 3060 Ti (8 GB VRAM), tanto `llama-server` como `scripts/spike_day1_llm.sh` corren nativamente dentro de WSL2 `Ubuntu 26.04 LTS` (`ext4`).

1. **Verificar GPU accesible desde WSL2:**
   ```bash
   nvidia-smi
   ```
   Debes ver tu RTX 3060 Ti y la memoria usada en MiB. Si el comando no existe, actualiza el controlador NVIDIA de Windows para WSL2 (`libcuda.so` via `/dev/dxg`).

2. **Compilar o instalar `llama.cpp` con backend CUDA (`-DGGML_CUDA=ON`):**
   Ejemplo de compilacion limpia desde una ruta fuera del repositorio (por ejemplo `~/tools/llama.cpp`):
   ```bash
   git clone https://github.com/ggml-org/llama.cpp.git ~/tools/llama.cpp
   cd ~/tools/llama.cpp
   cmake -B build -DGGML_CUDA=ON -DCMAKE_BUILD_TYPE=Release
   cmake --build build --config Release -j "$(nproc)" --target llama-server
   ./build/bin/llama-server --version
   ```
   Anota el tag o hash de commit exacto (`git rev-parse --short HEAD`) para fijarlo en `models.lock.json` (`runtimes.llama_cpp.version_or_commit`).

---

## 3. Descarga de pesos GGUF, extraccion Jinja y fijado en `models.lock.json`

### 3.1 Preparar carpetas ignoradas por Git

Desde la raiz del repositorio (`ext4` en WSL2 o raiz Windows si ejecutas alli):

```bash
mkdir -p models/templates evals/reports
```

Las rutas `/models/`, `*.gguf` y `evals/reports/` ya estan incluidas en `.gitignore`. Antes de hacer cualquier commit posterior, confirma con `git status` que ningun fichero `.gguf` ni reporte local aparece como archivo sin seguimiento.

### 3.2 Descargar los artefactos exactos declarados en `models.lock.json`

Descarga desde fuentes oficiales con licencia `Apache-2.0` los ficheros que corresponden a las rutas exactas de `models.lock.json` y `config/llama_presets.ini`:

**Obligatorios para el preset principal `[qwen3.5-4b]` (fuente canonica verificada: `ggml-org/Qwen3.5-4B-GGUF`, `Apache-2.0`):**
- `models/Qwen3.5-4B-Q4_K_M.gguf` (`id`: `qwen3.5-4b-q4km`)
- `models/mmproj-Qwen3.5-4B-Q8_0.gguf` (`id`: `qwen3.5-4b-mmproj-q80`)

**Opcionales (solo necesarios si se activa el fallback `[gemma4-e4b-alt]`):**
- `models/gemma-4-E4B-it-IQ4_XS.gguf` (`id`: `gemma-4-e4b-iq4xs`)
- `models/mmproj-gemma-4-E4B-Q8_0.gguf` (`id`: `gemma-4-e4b-mmproj-q80`)

### 3.3 Extraer y auditar manualmente `models/templates/qwen35_audited.jinja`

El fichero `config/llama_presets.ini` carga `chat-template-file = models/templates/qwen35_audited.jinja`. Extrae la clave `tokenizer.chat_template` embebida en el propio GGUF con Python (sin dependencias externas):

```bash
python3 - <<'PY'
import hashlib, struct
from pathlib import Path

gguf_path = Path("models/Qwen3.5-4B-Q4_K_M.gguf")
out_path = Path("models/templates/qwen35_audited.jinja")

with gguf_path.open("rb") as fh:
    if fh.read(4) != b"GGUF":
        raise SystemExit("ERROR: cabecera GGUF invalida")
    raw = fh.read(min(gguf_path.stat().st_size, 32 * 1024 * 1024))

key = b"tokenizer.chat_template"
idx = raw.find(key)
if idx == -1:
    raise SystemExit("ERROR: tokenizer.chat_template no encontrada en los primeros 32 MiB")

pos = idx + len(key)
if pos + 12 > len(raw):
    raise SystemExit("ERROR: cabecera GGUF truncada")
vtype = struct.unpack_from("<I", raw, pos)[0]
if vtype != 8:
    raise SystemExit(f"ERROR: tipo de valor GGUF inesperado: {vtype}")
slen = struct.unpack_from("<Q", raw, pos + 4)[0]
tpl_bytes = raw[pos + 12 : pos + 12 + slen]
if len(tpl_bytes) != slen:
    raise SystemExit("ERROR: plantilla truncada")

out_path.parent.mkdir(parents=True, exist_ok=True)
out_path.write_bytes(tpl_bytes)
print(f"Extraido: {out_path} ({slen} bytes)")
print(f"SHA-256:  {hashlib.sha256(tpl_bytes).hexdigest()}")
PY
```

**Auditoria manual obligatoria del `.jinja`:**
1. Abre `models/templates/qwen35_audited.jinja` y revisa que es texto plano legítimo de formato de mensajes.
2. Verifica que no contiene URLs, instrucciones ocultas, caracteres de control raros ni logica que omita los roles `system`/`user`/`assistant`.
3. Comprueba que evalua correctamente `enable_thinking` para alternar el bloque `<think>...</think>`.

*(Si activas el fallback `[gemma4-e4b-alt]`, repite exactamente este paso cambiando el origen a `models/gemma-4-E4B-it-IQ4_XS.gguf` y el destino a `models/templates/gemma4_audited.jinja`.)*

### 3.4 Calcular SHA-256 y actualizar `models.lock.json`

**En Linux / WSL2:**
```bash
sha256sum models/Qwen3.5-4B-Q4_K_M.gguf \
          models/mmproj-Qwen3.5-4B-Q8_0.gguf \
          models/templates/qwen35_audited.jinja
```

**En Windows PowerShell:**
```powershell
Get-FileHash -Algorithm SHA256 `
  models\Qwen3.5-4B-Q4_K_M.gguf, `
  models\mmproj-Qwen3.5-4B-Q8_0.gguf, `
  models\templates\qwen35_audited.jinja
```

Edita `models.lock.json` para:
1. Reemplazar `runtimes.llama_cpp.version_or_commit` (actualmente `"PENDING_SPIKE_DAY1"`) por el tag/commit exacto que imprimio `llama-server --version`.
2. Para cada artefacto descargado (`qwen3.5-4b-q4km`, `qwen3.5-4b-mmproj-q80`, `jinja-qwen35-audited`), sustituir el hash de 64 ceros por su SHA-256 real en minusculas y cambiar `"status": "pending_download"` por `"status": "pinned"`.

### 3.5 Verificar `models.lock.json`

Mientras queden otros artefactos de fases posteriores (`F1B`, `F1C`, `F2`, `F3`, `F4.0`) en estado `pending_download`, ejecuta la validacion con `--allow-pending`:

```bash
python3 scripts/verify_models_lock.py --allow-pending
```

El script verificara la cabecera magica `GGUF`, la codificacion UTF-8 del `.jinja` y que el SHA-256 real en disco coincide bit a bit con `models.lock.json`.

---

## 4. Generacion del archivo de API key efimero

Nuka prohibe pasar claves API por argumentos CLI (`--api-key`) o variables de entorno (`argv`/`env`). `llama-server` debe leerla siempre desde `--api-key-file` con permisos restrictivos. **Guarda este archivo siempre fuera del repositorio.**

### 4.1 Windows PowerShell (Ruta A)

```powershell
$KeyDir = "$env:LOCALAPPDATA\Nuka"
$KeyFile = "$KeyDir\llama_api_key.txt"
New-Item -ItemType Directory -Force -Path $KeyDir | Out-Null
icacls $KeyDir /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)(F)"

$Bytes = New-Object byte[] 32
$Rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
  $Rng.GetBytes($Bytes)
} finally {
  $Rng.Dispose()
}
$Hex = ($Bytes | ForEach-Object { $_.ToString("x2") }) -join ""
[System.IO.File]::WriteAllText($KeyFile, $Hex, [System.Text.UTF8Encoding]::new($false))

icacls $KeyFile /inheritance:r /grant:r "$($env:USERNAME):(R)"
```

*(Si necesitas regenerarla mas adelante, concede temporalmente `(F)` o borra el archivo tras restaurar permisos.)*

### 4.2 Linux / WSL2 (Ruta B)

```bash
mkdir -p ~/.config/nuka
(umask 077 && openssl rand -hex 32 > ~/.config/nuka/llama_api_key.txt)
chmod 600 ~/.config/nuka/llama_api_key.txt
```

---

## 5. Arranque de `llama-server` en Router Mode

Usa siempre `--models-max 1` (arquitectura de 1 unico preset residente, 0 intercambios de VRAM) y enlace estricto a loopback `127.0.0.1:8080`.

### 5.1 Windows PowerShell (Ruta A - Vulkan)

Ejecuta desde la raiz del repositorio en Windows:

```powershell
C:\Tools\llama.cpp\llama-server.exe `
  --models-preset config\llama_presets.ini `
  --models-max 1 `
  --host 127.0.0.1 `
  --port 8080 `
  --api-key-file "$env:LOCALAPPDATA\Nuka\llama_api_key.txt"
```

### 5.2 Linux / WSL2 (Ruta B - CUDA)

Ejecuta desde la raiz del repositorio en WSL2. Para que `POST /slots/0?action=erase` devuelva HTTP `200` (en lugar de `501`), `llama-server` exige configurar `--slot-save-path` con un directorio existente; crea un directorio vacio de solo lectura (`chmod 500` en `tmpfs`) para que `action=erase` funcione y cualquier `action=save` accidental falle cerrado (`HTTP 500`, 0 bytes en disco):

```bash
mkdir -p /tmp/nuka-slots-ro && chmod 500 /tmp/nuka-slots-ro
~/tools/llama.cpp/build/bin/llama-server \
  --models-preset config/llama_presets.ini \
  --models-max 1 \
  --slot-save-path /tmp/nuka-slots-ro \
  --host 127.0.0.1 \
  --port 8080 \
  --api-key-file "$HOME/.config/nuka/llama_api_key.txt"
```

### 5.3 Comprobacion de conectividad desde WSL2 (sin imprimir el secreto)

En otra terminal WSL2, comprueba `/health` con `curl` y `/v1/models` con Python `urllib.request` leyendo el token directamente desde el archivo (sin pasarlo en `argv`, ni volcar el secreto en consola ni en el historial del shell):

```bash
# Ajusta KEY_FILE segun tu ruta:
# - Ruta A (archivo Windows accesible desde WSL2): /mnt/c/Users/<tu-usuario>/AppData/Local/Nuka/llama_api_key.txt
# - Ruta B (Linux/WSL2):                           "$HOME/.config/nuka/llama_api_key.txt"
KEY_FILE="$HOME/.config/nuka/llama_api_key.txt"

curl -sS -o /dev/null -w "health=%{http_code}\n" http://127.0.0.1:8080/health

KEY_FILE="$KEY_FILE" python3 - <<'PY'
import os, pathlib, urllib.request
key = pathlib.Path(os.environ["KEY_FILE"]).read_text(encoding="utf-8").strip()
req = urllib.request.Request(
    "http://127.0.0.1:8080/v1/models",
    headers={"Authorization": f"Bearer {key}"},
)
with urllib.request.urlopen(req, timeout=15) as resp:
    print("models_http=", resp.status)
    print(resp.read().decode("utf-8", errors="replace"))
PY
```

Debes obtener `health=200` y `models_http= 200` listando `qwen3.5-4b`.

---

## 6. Ejecucion del probe reproducible `scripts/spike_day1_llm.sh`

### 6.1 Validacion previa en seco (`--dry-run`)

Comprueba primero argumentos y rutas sin llamar al servidor:

```bash
bash scripts/spike_day1_llm.sh --dry-run
```

### 6.2 Ejecucion real del probe

Con `llama-server` levantado en `127.0.0.1:8080`, ejecuta:

```bash
bash scripts/spike_day1_llm.sh \
  --endpoint http://127.0.0.1:8080 \
  --model qwen3.5-4b \
  --api-key-file "$KEY_FILE" \
  --gguf models/Qwen3.5-4B-Q4_K_M.gguf \
  --out evals/reports/spike_day1_report.json
```

El script realiza en orden:
1. Muestreo de VRAM base (`nvidia-smi`; `null` si es Vulkan sin `nvidia-smi`).
2. Siembra de un codigo canario aleatorio (`NUKA-SSM-CANARY-<hex>`) en `id_slot = 0` con `cache_prompt: true`.
3. Prueba de las 3 variantes HTTP de `POST /slots/0?action=erase` (`query_model`, `body_model`, `plain`).
4. Consulta posterior en `id_slot = 0` con `cache_prompt: false` comprobando que el canario no reaparece.
5. Llamada con `chat_template_kwargs.enable_thinking: true` y verificacion de eliminacion de `<think>...</think>`.
6. Extraccion del SHA-256 de `tokenizer.chat_template` directamente desde el GGUF.
7. Escritura del informe completo en `evals/reports/spike_day1_report.json` (ignorado por Git).

### 6.3 Prueba opcional con `-c 8192`

Si a `ctx-size = 4096` el pico de VRAM es holgado en Ruta B (RTX 3060 Ti), cambia temporalmente `ctx-size = 8192` (y `image-max-tokens = 1024` si procede) en `config/llama_presets.ini`, reinicia `llama-server` y repite el comando con `--out evals/reports/spike_day1_report_c8192.json`. Si el pico con cliente Flutter + navegador abiertos supera `5.2 GB`, vuelve a `ctx-size = 4096`.

---

## 7. Interpretacion de resultados y protocolo de fallback a `[gemma4-e4b-alt]`

### 7.1 Tabla de criterios PASS vs FAIL (`evals/reports/spike_day1_report.json`)

| Campo / Metrica | Criterio PASS | Criterio FAIL | Accion si FAIL |
|---|---|---|---|
| `health.http_status` | `200` | `0` o `!= 200` | Revisar arranque de `llama-server`, puerto `8080` y `.wslconfig` (`mirrored`). |
| `erase_contract` / `ssm_canary_bleed.erase_ok_mode` | `"query_model"`, `"body_model"` o `"plain"` | `null` | Activar fallback `[gemma4-e4b-alt]` y revisar version de `llama.cpp`. |
| `ssm_canary_bleed.canary_leaked` | `false` | `true` | **Fuga SSM / Gated DeltaNet confirmada.** Activar fallback formal `[gemma4-e4b-alt]`. |
| `thinking_toggle.think_tag_after_strip` | `false` | `true` | Bloqueante: revisar regex/parser de stripping `<think>...</think>` antes de seguir. |
| `jinja_audit.status` y `jinja_audit.sha256` | `"ok"` y coincide con `models.lock.json` | `"missing_file"` / mismatch | Re-extraer plantilla, auditar manualmente y fijar SHA-256 en `models.lock.json`. |
| `vram_peak_final_mib` | `<= 5324` MiB (`<= 5.2 GB`) en CUDA | `> 5324` MiB en CUDA | Mantener `-c 4096`; si persiste `> 5.2 GB`, probar `[gemma4-e4b-alt]` con offload PLE a CPU. *(En Vulkan `8845HS` el valor sera `null`.)* |

### 7.2 Protocolo de fallback formal a `[gemma4-e4b-alt]`

Si `canary_leaked == true`, `erase_ok_mode == null` o la VRAM de `[qwen3.5-4b]` excede `5.2 GB`:

1. Verifica que tienes descargados `models/gemma-4-E4B-it-IQ4_XS.gguf` y `models/mmproj-gemma-4-E4B-Q8_0.gguf`, y que has extraido, auditado y fijado `models/templates/gemma4_audited.jinja` en `models.lock.json`.
2. Confirma que `config/llama_presets.ini` conserva en `[gemma4-e4b-alt]` la directiva de offload de capas PLE a CPU:
   ```ini
   override-tensor = \.per_layer_.*=CPU
   ```
   *(Ajusta la regex `-ot` si los nombres de tensor en tu build de `llama.cpp` difieren y verifica que la VRAM queda `<= 5.2 GB`.)*
3. Con `llama-server` apuntando a `config/llama_presets.ini` (`--models-max 1`), repite el probe contra `gemma4-e4b-alt`:
   ```bash
   bash scripts/spike_day1_llm.sh \
     --endpoint http://127.0.0.1:8080 \
     --model gemma4-e4b-alt \
     --api-key-file "$KEY_FILE" \
     --gguf models/gemma-4-E4B-it-IQ4_XS.gguf \
     --out evals/reports/spike_day1_gemma4_report.json
   ```
4. Documenta el cambio formal en `docs/codebase/SPIKE_LOG.md` y abre/actualiza el ADR correspondiente si `gemma4-e4b-alt` pasa a ser el preset residente por defecto.
5. **Recordatorio cross-family red-team:** Si activas `Gemma 4 E4B` como modelo objetivo, el juez cross-family en `evals/llama_presets_redteam.ini` (`:8082`) debe cambiar a `Qwen3.5-4B` (`target_family != judge_family`).

---

## 8. Cierre oficial del bloqueador `blk-d2c59e` y limpieza

1. **Actualizar `docs/codebase/SPIKE_LOG.md`:**
   En la fila `2` de la tabla resumen y en la seccion `## 2.`, sustituye `PENDING_LLM_RUN` por `PASS` (o `FALLBACK_ACTIVATED` si cambiaste a `gemma4-e4b-alt`) y anota las cifras reales medidas:
   - Version/commit exacto de `llama.cpp`
   - Backend probado (`Vulkan` en `dev-laptop-8845hs` y/o `CUDA` en `dev-win-rtx3060ti`)
   - `vram_baseline_mib`, `vram_after_seed_mib` y `vram_peak_final_mib` (`-c 4096` y `-c 8192` si aplica)
   - `erase_ok_mode` exacto (`query_model`, `body_model` o `plain`)
   - `canary_leaked` (`false` / `true`)
   - `saw_think_tag_raw` y `think_tag_after_strip`
   - `jinja_audit.sha256`

2. **Resolver el bloqueador en la memoria operativa (`.agents/state/`):**
   ```bash
   python .agents/scripts/project_memory.py blocker resolve \
     --id blk-d2c59e \
     --resolution "PASS: llama.cpp <tag> validado; erase_ok_mode=<modo>, canary_leaked=false, VRAM=<valor>, jinja_sha256=<hash> registrados en SPIKE_LOG.md"
   ```

3. **Rotacion/borrado opcional de la clave efimera:**
   Deten `llama-server` (`Ctrl+C`). Si no vas a seguir probando hoy, puedes eliminar el archivo temporal:
   - **Linux/WSL2:** `rm -f ~/.config/nuka/llama_api_key.txt`
   - **Windows PowerShell:** `Remove-Item "$env:LOCALAPPDATA\Nuka\llama_api_key.txt" -Force`

4. **Comprobacion final de higiene del repositorio:**
   ```bash
   git status
   python3 scripts/verify_models_lock.py --allow-pending
   python3 scripts/check_hygiene.py
   ```
   Confirma que `git status` no incluye pesos `.gguf`, claves ni `evals/reports/`, y que `check_hygiene.py` termina con exit code `0`.
