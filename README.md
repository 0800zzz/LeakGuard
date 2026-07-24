# LeakGuard SIEM

Detección de fugas de credenciales en código, con un motor de decisión por IA que
recorta los falsos positivos (tests, mocks, documentación) antes de alertar.
Interfaz oscura estilo SIEM (Wazuh-like) con runbooks de remediación.

## Qué hace

- **Scanner (`src/scanner.py`)** — regex + entropía de Shannon para detectar
  cloud credentials (AWS/GCP), connection strings (Postgres/Mongo/Redis),
  private keys (RSA/PGP), API tokens (Stripe/Slack/GitHub) y JWT.
- **AI Decision Engine (`src/ai_engine.py`)** — evalúa el contexto (líneas vecinas,
  nombre de archivo, nombre de variable) para clasificar un hallazgo como falso
  positivo, asignar severidad (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`) y generar un
  runbook de remediación. Backends: Groq API u Ollama local.
- **Consola SIEM (`static/`)** — panel dark con breakdown de severidad, matriz de
  tipos de fuga y remediación copiable a la terminal.

## Uso

```bash
pip install -r requirements.txt
cp .env.example .env        # opcional: GROQ_API_KEY para el motor IA
python -m src.server
# http://localhost:8080
```

Sin API key el motor cae a heurísticas locales; con `GROQ_API_KEY` usa el LLM.

## Nota

`demo_targets/` contiene secretos **sintéticos** (falsos) a propósito: son el
objetivo de prueba del scanner, no credenciales reales.

## Stack

Python · Flask · Groq / Ollama · regex + entropía de Shannon · HTML/CSS/JS
