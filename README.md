# LeakGuard

Escáner de credenciales filtradas en código, con triage de falsos positivos y un panel
web. Proyecto de aprendizaje: para uso en producción, mirá
[gitleaks](https://github.com/gitleaks/gitleaks) o
[TruffleHog](https://github.com/trufflesecurity/trufflehog).

## Qué hace

- **Scanner (`src/scanner.py`)**: regex para claves de AWS y GCP, conexiones a bases de
  datos, claves privadas (RSA, EC, OpenSSH, PKCS#8, PGP), tokens de Stripe, Slack, GitHub,
  Twilio y OpenAI, y JWT.
- **Triage (`src/ai_engine.py`)**: decide si es un falso positivo, asigna severidad y
  sugiere cómo remediarlo. Usa Groq, un modelo local de Ollama o heurísticas propias.
  Al modelo nunca le llega el secreto completo.
- **GitHub (`src/github_app.py`)**: recibe el webhook de un PR, escanea los archivos
  cambiados y publica un commit status y un comentario. Si no pudo leer algún archivo,
  el status queda en `error`, no en verde.
- **Panel (`static/`)**: hallazgos por severidad y tipo.

## Uso

Requiere Python 3.10 o superior, sin dependencias.

```bash
cp .env.example .env        # opcional
python -m src.server
# http://localhost:8080
```

El panel arranca con `demo_targets/`, que tiene secretos **falsos** a propósito. Para
escanear otra carpeta:

```bash
LEAKGUARD_SCAN_ROOT=~/proyectos python -m src.server
curl -H 'Content-Type: application/json' -d '{"path":"/home/vos/proyectos/app"}' \
  http://localhost:8080/api/scan/path
```

## Pruebas

```bash
python -m unittest -v
```

## Límites

- Sólo mira el contenido actual, no el historial de Git.
- No tiene login: escucha en `127.0.0.1`.
- Los archivos de más de 1 MB de un PR no se escanean; el status lo avisa.
