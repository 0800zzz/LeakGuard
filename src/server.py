import os
import sys
import json
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from src.scanner import RawScanner, mask_secret, risk_score
from src.ai_engine import AIDecisionEngine
from src.github_app import GitHubIntegration
from src.live_validator import LiveValidator

# Directorio raíz del proyecto
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(ROOT_DIR, "static")
DEMO_DIR = os.path.join(ROOT_DIR, "demo_targets")

# Almacén temporal en memoria para reportes de escaneo
SCAN_HISTORY = []

# Los payloads de webhook de GitHub llegan a 25 MB como máximo
MAX_BODY = 25 * 1024 * 1024


def load_env(path: str = os.path.join(ROOT_DIR, ".env")) -> None:
    """Carga pares KEY=VALUE de .env sin pisar variables ya definidas."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            key, sep, value = line.strip().partition("=")
            if sep and not key.startswith("#"):
                os.environ.setdefault(key.strip(), value.strip().strip("\"'"))


def allowed_scan_path(path: str) -> bool:
    """Sólo se escanea dentro de LEAKGUARD_SCAN_ROOT; sin configurarlo, nada."""
    root = os.environ.get("LEAKGUARD_SCAN_ROOT", "").strip()
    if not root or not path:
        return False
    root, path = os.path.realpath(root), os.path.realpath(path)
    return os.path.isdir(path) and os.path.commonpath([root, path]) == root


def run_demo_scan(target_dir: str = DEMO_DIR) -> dict:
    """Ejecuta un escaneo sobre la carpeta indicada (o demo_targets) y clasifica con IA."""
    raw_candidates = RawScanner.scan_directory(target_dir)

    # Contar archivos realmente escaneados en el directorio objetivo
    files_scanned = 0
    for dirpath, _dirnames, filenames in os.walk(target_dir):
        files_scanned += len(filenames)
    
    verified_leaks = []
    false_positives_count = 0
    
    for cand in raw_candidates:
        eval_result = AIDecisionEngine.evaluate_candidate(cand)
        if eval_result.get("is_false_positive", False):
            false_positives_count += 1
        else:
            # Enmascarar el secreto para mostrar
            masked = mask_secret(cand.get("raw_match", ""))

            leak_entry = {
                "id": f"leak_{len(verified_leaks)+1}",
                "pattern_name": cand.get("pattern_name"),
                "leak_type": eval_result.get("leak_type", cand.get("leak_type")),
                "severity": eval_result.get("severity", cand.get("default_severity")),
                "file_path": os.path.relpath(cand.get("file_path", ""), ROOT_DIR),
                "line_number": cand.get("line_number"),
                "masked_secret": masked,
                "entropy": cand.get("entropy"),
                "confidence": eval_result.get("confidence", 0.99),
                "ai_analysis": eval_result.get("ai_analysis", ""),
                "remediation_steps": eval_result.get("remediation_steps", ""),
                "status": "ACTIVE"
            }

            # Validación en vivo (opcional, controlada por variable de entorno)
            if os.environ.get('LEAKGUARD_LIVE_VALIDATE', 'false').lower() == 'true':
                validation = LiveValidator.validate_secret(cand)
                leak_entry['validation_status'] = validation.get('validation_status', 'UNKNOWN')
                leak_entry['validation_details'] = validation.get('validation_details', '')
            else:
                leak_entry['validation_status'] = 'PENDING'
                leak_entry['validation_details'] = 'Live validation disabled'

            verified_leaks.append(leak_entry)

    total_scanned = len(raw_candidates)
    noise_reduction = round((false_positives_count / max(1, total_scanned)) * 100, 1)

    # Conteo por gravedad
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    type_counts = {
        "Cloud Credentials": 0,
        "Database Connection Strings": 0,
        "Private & Crypto Keys": 0,
        "API & SaaS Tokens": 0,
        "Authentication Tokens": 0
    }

    for lk in verified_leaks:
        s = lk["severity"]
        if s in sev_counts:
            sev_counts[s] += 1
        t = lk["leak_type"]
        if t in type_counts:
            type_counts[t] += 1
        else:
            type_counts["API & SaaS Tokens"] += 1

    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target": target_dir,
        "metrics": {
            "total_artifacts_scanned": files_scanned,
            "raw_candidates_detected": total_scanned,
            "false_positives_filtered": false_positives_count,
            "noise_reduction_rate": f"{noise_reduction}%",
            "active_leaks": len(verified_leaks),
            "risk_score": risk_score(sev_counts)
        },
        "severity_breakdown": sev_counts,
        "leak_type_breakdown": type_counts,
        "events": verified_leaks
    }
    SCAN_HISTORY.append(report)
    return report

class LeakGuardHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC_DIR, **kwargs)

    def _send_json(self, code: int, data: dict) -> None:
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes | None:
        """Lee el cuerpo; responde el error y devuelve None si el tamaño no es válido."""
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self._send_json(413, {"error": "Invalid body size"})
            return None
        return self.rfile.read(length)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/status":
            github = GitHubIntegration()
            self._send_json(200, {
                "status": "ONLINE",
                "engine": "LeakGuard v2.0.0",
                "github": {"configured": bool(github.github_token and github.webhook_secret)},
            })
        elif path == "/api/scans/latest":
            if not SCAN_HISTORY:
                run_demo_scan()
            self._send_json(200, SCAN_HISTORY[-1])
        else:
            super().do_GET()

    def do_POST(self):
        path = urlparse(self.path).path
        if path not in ("/api/github/webhook", "/api/scan/trigger", "/api/scan/path"):
            self._send_json(404, {"error": "Not found"})
            return
        # Exigir JSON obliga al navegador a un preflight que este servidor no responde:
        # así otra página abierta no puede disparar escaneos.
        if self.headers.get_content_type() != "application/json":
            self._send_json(415, {"error": "Content-Type must be application/json"})
            return
        body = self._read_body()
        if body is None:
            return

        github = GitHubIntegration()
        if path == "/api/github/webhook":
            if not github.webhook_secret:
                self._send_json(503, {"error": "GITHUB_WEBHOOK_SECRET is not configured"})
                return
            if not github.verify_webhook_signature(body, self.headers.get("X-Hub-Signature-256", "")):
                self._send_json(401, {"error": "Invalid signature"})
                return
        elif path == "/api/scan/trigger":
            self._send_json(200, run_demo_scan())
            return

        try:
            payload = json.loads(body)
        except ValueError:
            payload = None
        if not isinstance(payload, dict):
            self._send_json(400, {"error": "Invalid JSON"})
            return

        if path == "/api/github/webhook":
            self._send_json(200, github.handle_webhook(self.headers.get("X-GitHub-Event", ""), payload))
            return
        target = payload.get("path")
        if not isinstance(target, str) or not allowed_scan_path(target):
            self._send_json(403, {"error": "Path is outside LEAKGUARD_SCAN_ROOT"})
            return
        self._send_json(200, run_demo_scan(target_dir=target))

def main():
    load_env()
    port = int(os.environ.get("SERVER_PORT", 8080))
    host = os.environ.get("SERVER_HOST", "127.0.0.1")
    
    # Pre-ejecutar un escaneo demo al iniciar para tener datos listos
    run_demo_scan()
    
    server = None
    ports_to_try = [port, 8585, 8088, 8081, 5000, 3000] if "SERVER_PORT" not in os.environ else [port]
    for p in ports_to_try:
        try:
            server = ThreadingHTTPServer((host, p), LeakGuardHandler)
            port = p
            break
        except (OSError, PermissionError) as e:
            if p == ports_to_try[-1]:
                raise e
            continue

    github = GitHubIntegration()
    gh_status = "CONFIGURED" if github.github_token and github.webhook_secret else "NOT CONFIGURED"

    print("====================================================================")
    print(" 🛡️  LeakGuard // AI Secrets Leak Hunter v2.0.0")
    print("====================================================================")
    print(f" [*] Panel disponible en          : http://localhost:{port}")
    print(f" [*] API Endpoint                 : http://localhost:{port}/api/scans/latest")
    print(f" [*] GitHub Webhook               : http://localhost:{port}/api/github/webhook")
    print(f" [*] GitHub Status                : {gh_status}")
    print(" [*] Presiona Ctrl+C para detener el servidor.")
    print("====================================================================")
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n [!] Servidor detenido.")
        server.server_close()

if __name__ == "__main__":
    main()
