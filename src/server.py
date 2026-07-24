import os
import sys
import json
from datetime import datetime, timezone
from http.server import HTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

if hasattr(sys.stdout, 'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8', errors='replace')
if hasattr(sys.stderr, 'reconfigure'):
    sys.stderr.reconfigure(encoding='utf-8', errors='replace')

from src.scanner import RawScanner
from src.ai_engine import AIDecisionEngine
from src.github_app import GitHubApp
from src.live_validator import LiveValidator

# Directorio raíz del proyecto
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC_DIR = os.path.join(ROOT_DIR, "static")
DEMO_DIR = os.path.join(ROOT_DIR, "demo_targets")

# Almacén temporal en memoria para reportes de escaneo
SCAN_HISTORY = []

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
            # Enmascarar el secreto para mostrar en el SIEM
            raw = cand.get("raw_match", "")
            masked = raw[:4] + "*" * max(4, len(raw)-8) + raw[-4:] if len(raw) > 8 else "****"
            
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
            "risk_score": 88 if sev_counts["CRITICAL"] > 0 else 65
        },
        "severity_breakdown": sev_counts,
        "leak_type_breakdown": type_counts,
        "events": verified_leaks
    }
    SCAN_HISTORY.append(report)
    return report

class SIEMRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=STATIC_DIR, **kwargs)

    def _send_cors_headers(self):
        """Agrega cabeceras CORS a la respuesta."""
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Methods', 'GET, POST, OPTIONS')
        self.send_header('Access-Control-Allow-Headers', 'Content-Type, X-Hub-Signature-256, X-GitHub-Event')

    def do_OPTIONS(self):
        """Maneja peticiones preflight CORS."""
        self.send_response(204)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/status":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            github_app = GitHubApp()
            self.wfile.write(json.dumps({
                "status": "ONLINE",
                "engine": "LeakGuard SIEM v2.0.0",
                "github_app": {
                    "configured": github_app.app_id is not None,
                    "app_id": github_app.app_id
                }
            }).encode("utf-8"))
            return

        if parsed.path == "/api/scans/latest":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            if not SCAN_HISTORY:
                run_demo_scan()
            self.wfile.write(json.dumps(SCAN_HISTORY[-1]).encode("utf-8"))
            return

        super().do_GET()

    def do_POST(self):
        parsed = urlparse(self.path)

        if parsed.path == "/api/github/webhook":
            content_length = int(self.headers.get('Content-Length', 0))
            body = self.rfile.read(content_length)

            # Verificar firma del webhook
            signature = self.headers.get('X-Hub-Signature-256', '')
            event_type = self.headers.get('X-GitHub-Event', '')

            github_app = GitHubApp()

            if github_app.webhook_secret and not github_app.verify_webhook_signature(body, signature):
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self._send_cors_headers()
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Invalid signature"}).encode("utf-8"))
                return

            payload = json.loads(body.decode('utf-8'))
            result = github_app.handle_webhook(event_type, payload)

            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps(result).encode("utf-8"))
            return

        if parsed.path == "/api/scan/trigger":
            # Disparar escaneo en tiempo real
            report = run_demo_scan()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps(report).encode("utf-8"))
            return

        if parsed.path == "/api/scan/path":
            content_length = int(self.headers.get('Content-Length', 0))
            body = json.loads(self.rfile.read(content_length).decode('utf-8'))
            target_path = body.get('path', '')
            if not target_path or not os.path.exists(target_path):
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self._send_cors_headers()
                self.end_headers()
                self.wfile.write(json.dumps({"error": "Invalid path"}).encode("utf-8"))
                return
            report = run_demo_scan(target_dir=target_path)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(json.dumps(report).encode("utf-8"))
            return

        self.send_response(404)
        self.end_headers()

def main():
    port = int(os.environ.get("SERVER_PORT", 8080))
    host = os.environ.get("SERVER_HOST", "0.0.0.0")
    
    # Pre-ejecutar un escaneo demo al iniciar para tener datos listos
    run_demo_scan()
    
    server = None
    ports_to_try = [port, 8585, 8088, 8081, 5000, 3000] if "SERVER_PORT" not in os.environ else [port]
    for p in ports_to_try:
        try:
            server = HTTPServer((host, p), SIEMRequestHandler)
            port = p
            break
        except (OSError, PermissionError) as e:
            if p == ports_to_try[-1]:
                raise e
            continue

    github_app = GitHubApp()
    gh_status = "CONFIGURED" if github_app.app_id else "NOT CONFIGURED"

    print("====================================================================")
    print(" 🛡️  LeakGuard SIEM™ // AI Secrets Leak Hunter v2.0.0")
    print("====================================================================")
    print(f" [*] SIEM Dashboard disponible en : http://localhost:{port}")
    print(f" [*] API Endpoint                 : http://localhost:{port}/api/scans/latest")
    print(f" [*] GitHub App Webhook           : http://localhost:{port}/api/github/webhook")
    print(f" [*] GitHub App Status            : {gh_status}")
    print(" [*] Presiona Ctrl+C para detener el servidor SOC.")
    print("====================================================================")
    
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n [!] Servidor SIEM detenido.")
        server.server_close()

if __name__ == "__main__":
    main()
