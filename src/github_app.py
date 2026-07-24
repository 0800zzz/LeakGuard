import os
import json
import hmac
import hashlib
import base64
import urllib.request
import urllib.error
import urllib.parse
import tempfile
import shutil
import time
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional, Tuple

from src.scanner import RawScanner
from src.ai_engine import AIDecisionEngine

# Importación condicional de LiveValidator (módulo en desarrollo)
try:
    from src.live_validator import LiveValidator
    _HAS_LIVE_VALIDATOR = True
except ImportError:
    _HAS_LIVE_VALIDATOR = False


class GitHubApp:
    """
    Integración GitHub App para LeakGuard SIEM™.

    Escanea Pull Requests en busca de secretos filtrados, publica los resultados
    como Check Runs y comentarios en el PR. Soporta autenticación vía Personal
    Access Token (PAT) o GitHub App Installation Token.
    """

    # ── Mapa de emojis de severidad para reportes markdown ──────────────
    _SEVERITY_EMOJI: Dict[str, str] = {
        "CRITICAL": "🔴",
        "HIGH": "🟠",
        "MEDIUM": "🔵",
        "LOW": "🟢",
    }

    # ── Severidades que implican conclusión 'failure' en un Check Run ───
    _BLOCKING_SEVERITIES = {"CRITICAL", "HIGH"}

    def __init__(self) -> None:
        """Inicializa la instancia leyendo credenciales desde variables de entorno."""
        self.app_id: str = os.environ.get("GITHUB_APP_ID", "")
        self.webhook_secret: str = os.environ.get("GITHUB_WEBHOOK_SECRET", "")
        self.private_key_path: str = os.environ.get("GITHUB_APP_PRIVATE_KEY_PATH", "")
        # Para configuración inicial, también soportar autenticación por PAT
        self.github_token: str = os.environ.get("GITHUB_TOKEN", "")

    # ────────────────────────────────────────────────────────────────────
    # Verificación de firma del webhook
    # ────────────────────────────────────────────────────────────────────

    def verify_webhook_signature(self, payload_body: bytes, signature_header: str) -> bool:
        """
        Verifica la firma del payload del webhook usando HMAC-SHA256.

        Compara de forma timing-safe la firma recibida en el header
        ``X-Hub-Signature-256`` contra el HMAC calculado con el secreto
        compartido.

        Args:
            payload_body: Cuerpo crudo (bytes) de la solicitud HTTP.
            signature_header: Valor del header ``X-Hub-Signature-256``
                              (formato ``sha256=<hex>``).

        Returns:
            ``True`` si la firma es válida, ``False`` en caso contrario.
        """
        if not self.webhook_secret:
            print("[!] GITHUB_WEBHOOK_SECRET no configurado — verificación omitida.")
            return False

        if not signature_header or not signature_header.startswith("sha256="):
            return False

        expected_signature = (
            "sha256="
            + hmac.new(
                self.webhook_secret.encode("utf-8"),
                msg=payload_body,
                digestmod=hashlib.sha256,
            ).hexdigest()
        )
        return hmac.compare_digest(expected_signature, signature_header)

    # ────────────────────────────────────────────────────────────────────
    # Router principal de eventos webhook
    # ────────────────────────────────────────────────────────────────────

    def handle_webhook(self, event_type: str, payload: dict) -> dict:
        """
        Enruta los eventos del webhook al handler correspondiente.

        Eventos soportados:
        - ``pull_request`` (acciones *opened* y *synchronize*)
        - ``push`` (a cualquier rama)

        Args:
            event_type: Valor del header ``X-GitHub-Event``.
            payload: Cuerpo del webhook deserializado como diccionario.

        Returns:
            Diccionario con el resultado del procesamiento o un mensaje
            indicando que el evento fue ignorado.
        """
        if event_type == "pull_request":
            action = payload.get("action", "")
            if action in ("opened", "synchronize"):
                return self.handle_pull_request(payload)
            return {
                "status": "ignored",
                "reason": f"Acción de PR '{action}' no requiere escaneo.",
            }

        if event_type == "push":
            return self._handle_push(payload)

        return {
            "status": "ignored",
            "reason": f"Evento '{event_type}' no soportado por LeakGuard.",
        }

    # ────────────────────────────────────────────────────────────────────
    # Handler de Pull Request
    # ────────────────────────────────────────────────────────────────────

    def handle_pull_request(self, payload: dict) -> dict:
        """
        Procesa un evento de Pull Request: obtiene diff, escanea, reporta.

        Pipeline completo:
        1. Extraer metadatos del PR (owner, repo, número, SHA).
        2. Obtener archivos modificados vía GitHub API.
        3. Descargar el contenido de cada archivo.
        4. Escanear cada archivo con ``RawScanner.scan_file()``.
        5. Filtrar falsos positivos con ``AIDecisionEngine.evaluate_candidate()``.
        6. Opcionalmente validar en vivo con ``LiveValidator.validate_secret()``.
        7. Publicar resultados como Check Run y comentario en el PR.

        Args:
            payload: Payload completo del evento ``pull_request``.

        Returns:
            Reporte de escaneo enriquecido con resultados de Check Run y
            comentario.
        """
        pr = payload.get("pull_request", {})
        repo_info = payload.get("repository", {})

        owner = repo_info.get("owner", {}).get("login", "")
        repo_name = repo_info.get("name", "")
        pr_number = pr.get("number", 0)
        head_sha = pr.get("head", {}).get("sha", "")

        if not all([owner, repo_name, pr_number, head_sha]):
            return {"status": "error", "reason": "Payload incompleto — faltan campos requeridos."}

        print(f"[*] Escaneando PR #{pr_number} en {owner}/{repo_name} (SHA: {head_sha[:8]})")

        report = self.scan_pr_files(owner, repo_name, pr_number, head_sha)

        # Publicar resultados
        check_result = self.create_check_run(owner, repo_name, head_sha, report)
        comment_result = self.post_pr_comment(owner, repo_name, pr_number, report)

        report["check_run"] = check_result
        report["pr_comment"] = comment_result

        return report

    # ────────────────────────────────────────────────────────────────────
    # Handler de Push (escaneo básico de commits)
    # ────────────────────────────────────────────────────────────────────

    def _handle_push(self, payload: dict) -> dict:
        """
        Procesa un evento push escaneando los archivos modificados.

        Args:
            payload: Payload completo del evento ``push``.

        Returns:
            Reporte resumido del escaneo de los archivos modificados.
        """
        repo_info = payload.get("repository", {})
        owner = repo_info.get("owner", {}).get("login", "") or repo_info.get("owner", {}).get("name", "")
        repo_name = repo_info.get("name", "")
        head_sha = payload.get("after", "")
        ref = payload.get("ref", "")

        if not all([owner, repo_name, head_sha]):
            return {"status": "error", "reason": "Payload de push incompleto."}

        # Recopilar archivos únicos modificados en todos los commits del push
        changed_paths: List[str] = []
        for commit in payload.get("commits", []):
            changed_paths.extend(commit.get("added", []))
            changed_paths.extend(commit.get("modified", []))
        changed_paths = list(set(changed_paths))

        if not changed_paths:
            return {"status": "ok", "reason": "Push sin archivos modificados relevantes."}

        print(f"[*] Escaneando push a {ref} en {owner}/{repo_name} ({len(changed_paths)} archivos)")

        report = self._scan_file_list(owner, repo_name, changed_paths, head_sha)
        return report

    # ────────────────────────────────────────────────────────────────────
    # API de GitHub — Archivos de un PR
    # ────────────────────────────────────────────────────────────────────

    def get_pr_changed_files(self, owner: str, repo: str, pr_number: int) -> List[dict]:
        """
        Obtiene la lista de archivos modificados en un PR vía la API de GitHub.

        Pagina automáticamente para obtener todos los archivos si hay más de
        una página de resultados (máximo 100 por página, hasta 3000 archivos).

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            pr_number: Número del Pull Request.

        Returns:
            Lista de diccionarios con información de cada archivo cambiado.
        """
        all_files: List[dict] = []
        page = 1
        per_page = 100

        while True:
            endpoint = (
                f"/repos/{owner}/{repo}/pulls/{pr_number}/files"
                f"?per_page={per_page}&page={page}"
            )
            try:
                result = self._github_api_request("GET", endpoint)
            except Exception as exc:
                print(f"[!] Error obteniendo archivos del PR: {exc}")
                break

            if not isinstance(result, list):
                break

            all_files.extend(result)

            if len(result) < per_page:
                break
            page += 1
            # Límite de seguridad: máximo 30 páginas (3000 archivos)
            if page > 30:
                break

        return all_files

    # ────────────────────────────────────────────────────────────────────
    # API de GitHub — Contenido de un archivo
    # ────────────────────────────────────────────────────────────────────

    def get_file_content(self, owner: str, repo: str, path: str, ref: str) -> Optional[str]:
        """
        Obtiene el contenido de un archivo desde la API de GitHub.

        Usa el endpoint Contents API y decodifica el contenido base64.
        Archivos mayores a 1 MB no son soportados por este endpoint.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            path: Ruta del archivo dentro del repositorio.
            ref: Referencia Git (branch, tag o SHA del commit).

        Returns:
            Contenido del archivo como string, o ``None`` si falla.
        """
        encoded_path = urllib.parse.quote(path, safe="/")
        endpoint = f"/repos/{owner}/{repo}/contents/{encoded_path}?ref={ref}"

        try:
            result = self._github_api_request("GET", endpoint)
        except Exception as exc:
            print(f"[!] Error obteniendo contenido de {path}: {exc}")
            return None

        if not isinstance(result, dict):
            return None

        encoding = result.get("encoding", "")
        content_raw = result.get("content", "")

        if encoding == "base64" and content_raw:
            try:
                return base64.b64decode(content_raw).decode("utf-8", errors="replace")
            except Exception:
                return None

        # Si el contenido viene como texto plano (poco común)
        return content_raw if content_raw else None

    # ────────────────────────────────────────────────────────────────────
    # Pipeline de escaneo completo
    # ────────────────────────────────────────────────────────────────────

    def scan_pr_files(self, owner: str, repo: str, pr_number: int, head_sha: str) -> dict:
        """
        Pipeline completo: obtener archivos → escanear → filtrar con IA → validar → reportar.

        Crea un directorio temporal, descarga los archivos modificados del PR,
        los escanea con ``RawScanner``, filtra falsos positivos con
        ``AIDecisionEngine``, y opcionalmente valida con ``LiveValidator``.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            pr_number: Número del Pull Request.
            head_sha: SHA del commit HEAD del PR.

        Returns:
            Diccionario de reporte compatible con el formato de ``server.py``.
        """
        changed_files = self.get_pr_changed_files(owner, repo, pr_number)

        if not changed_files:
            return self._empty_report(owner, repo, pr_number, head_sha)

        # Filtrar archivos binarios y eliminados
        scannable = [
            f for f in changed_files
            if f.get("status") != "removed"
            and not self._is_binary_extension(f.get("filename", ""))
        ]

        file_paths = [f.get("filename", "") for f in scannable]
        return self._scan_file_list(owner, repo, file_paths, head_sha, pr_number=pr_number)

    def _scan_file_list(
        self,
        owner: str,
        repo: str,
        file_paths: List[str],
        ref: str,
        pr_number: Optional[int] = None,
    ) -> dict:
        """
        Escanea una lista de archivos descargándolos a un directorio temporal.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            file_paths: Rutas de los archivos a escanear.
            ref: Referencia Git para descargar el contenido.
            pr_number: Número de PR (opcional, para metadatos del reporte).

        Returns:
            Diccionario de reporte con resultados del escaneo.
        """
        tmp_dir = tempfile.mkdtemp(prefix="leakguard_scan_")
        verified_leaks: List[Dict[str, Any]] = []
        false_positives_count = 0
        files_scanned = 0
        live_validated_count = 0

        try:
            for file_path in file_paths:
                if self._is_binary_extension(file_path):
                    continue

                content = self.get_file_content(owner, repo, file_path, ref)
                if content is None:
                    continue

                # Escribir contenido a un archivo temporal preservando estructura
                safe_name = file_path.replace("/", "_").replace("\\", "_")
                tmp_file = os.path.join(tmp_dir, safe_name)

                try:
                    with open(tmp_file, "w", encoding="utf-8") as f:
                        f.write(content)
                except OSError:
                    continue

                files_scanned += 1

                # Paso 4: Escanear con RawScanner
                raw_candidates = RawScanner.scan_file(tmp_file)

                for candidate in raw_candidates:
                    # Sobrescribir file_path con la ruta real del repo
                    candidate["file_path"] = file_path

                    # Paso 5: Filtrar con AIDecisionEngine
                    eval_result = AIDecisionEngine.evaluate_candidate(candidate)

                    if eval_result.get("is_false_positive", False):
                        false_positives_count += 1
                        continue

                    # Paso 6: Validar con LiveValidator (si está disponible)
                    live_status = "NO_VALIDADO"
                    if _HAS_LIVE_VALIDATOR:
                        try:
                            validation = LiveValidator.validate_secret(candidate)
                            live_status = validation.get("status", "NO_VALIDADO")
                            live_validated_count += 1
                        except Exception as exc:
                            print(f"[!] LiveValidator falló para candidato: {exc}")

                    # Enmascarar el secreto
                    raw = candidate.get("raw_match", "")
                    masked = (
                        raw[:4] + "*" * max(4, len(raw) - 8) + raw[-4:]
                        if len(raw) > 8
                        else "****"
                    )

                    verified_leaks.append({
                        "id": f"leak_{len(verified_leaks) + 1}",
                        "pattern_name": candidate.get("pattern_name"),
                        "leak_type": eval_result.get("leak_type", candidate.get("leak_type")),
                        "severity": eval_result.get("severity", candidate.get("default_severity")),
                        "file_path": file_path,
                        "line_number": candidate.get("line_number"),
                        "masked_secret": masked,
                        "entropy": candidate.get("entropy"),
                        "confidence": eval_result.get("confidence", 0.99),
                        "ai_analysis": eval_result.get("ai_analysis", ""),
                        "remediation_steps": eval_result.get("remediation_steps", ""),
                        "live_validation": live_status,
                        "status": "ACTIVE",
                    })
        finally:
            # Paso 7 previo: Limpiar directorio temporal
            shutil.rmtree(tmp_dir, ignore_errors=True)

        return self._build_report(
            owner=owner,
            repo=repo,
            pr_number=pr_number,
            head_sha=ref,
            files_scanned=files_scanned,
            false_positives_count=false_positives_count,
            verified_leaks=verified_leaks,
            live_validated_count=live_validated_count,
        )

    # ────────────────────────────────────────────────────────────────────
    # Check Run
    # ────────────────────────────────────────────────────────────────────

    def create_check_run(self, owner: str, repo: str, head_sha: str, report: dict) -> dict:
        """
        Crea un GitHub Check Run con los resultados del escaneo.

        La conclusión será ``failure`` sólo si se encuentran fugas de
        severidad CRITICAL o HIGH. De lo contrario será ``success``.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            head_sha: SHA del commit a asociar al Check Run.
            report: Reporte de escaneo generado por ``scan_pr_files()``.

        Returns:
            Respuesta de la API de GitHub o diccionario de error.
        """
        severity_breakdown = report.get("severity_breakdown", {})
        has_blocking = any(
            severity_breakdown.get(sev, 0) > 0 for sev in self._BLOCKING_SEVERITIES
        )

        conclusion = "failure" if has_blocking else "success"
        summary = self._format_check_summary(report)

        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        data = {
            "name": "LeakGuard SIEM™ — Secrets Scanner",
            "head_sha": head_sha,
            "status": "completed",
            "conclusion": conclusion,
            "completed_at": now,
            "output": {
                "title": (
                    f"🔴 {report.get('metrics', {}).get('active_leaks', 0)} secretos filtrados detectados"
                    if has_blocking
                    else "✅ Sin secretos filtrados detectados"
                ),
                "summary": summary,
            },
        }

        try:
            return self._github_api_request("POST", f"/repos/{owner}/{repo}/check-runs", data)
        except Exception as exc:
            print(f"[!] Error creando Check Run: {exc}")
            return {"status": "error", "reason": str(exc)}

    # ────────────────────────────────────────────────────────────────────
    # Comentario en el PR
    # ────────────────────────────────────────────────────────────────────

    def post_pr_comment(self, owner: str, repo: str, pr_number: int, report: dict) -> dict:
        """
        Publica un comentario detallado en el PR con los hallazgos.

        El comentario incluye encabezado con branding, estadísticas resumidas,
        tabla de hallazgos con emojis de severidad, y pie de página.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            pr_number: Número del Pull Request.
            report: Reporte de escaneo generado por ``scan_pr_files()``.

        Returns:
            Respuesta de la API de GitHub o diccionario de error.
        """
        body = self._format_pr_comment(report)
        data = {"body": body}

        try:
            return self._github_api_request(
                "POST", f"/repos/{owner}/{repo}/issues/{pr_number}/comments", data
            )
        except Exception as exc:
            print(f"[!] Error publicando comentario en PR: {exc}")
            return {"status": "error", "reason": str(exc)}

    # ────────────────────────────────────────────────────────────────────
    # Formateo de reportes markdown
    # ────────────────────────────────────────────────────────────────────

    def _format_check_summary(self, report: dict) -> str:
        """
        Formatea los resultados del escaneo como markdown para el resumen del Check Run.

        Args:
            report: Reporte de escaneo completo.

        Returns:
            Cadena markdown con el resumen.
        """
        metrics = report.get("metrics", {})
        events = report.get("events", [])
        sev = report.get("severity_breakdown", {})

        lines = [
            "## 🛡️ LeakGuard SIEM™ — Resultado del Escaneo",
            "",
            f"- **Archivos escaneados:** {metrics.get('files_scanned', 0)}",
            f"- **Secretos detectados:** {metrics.get('active_leaks', 0)}",
            f"- **Falsos positivos filtrados:** {metrics.get('false_positives_filtered', 0)}",
            "",
        ]

        if metrics.get("active_leaks", 0) > 0:
            lines.append("### Desglose por Severidad")
            lines.append("")
            for sev_name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                count = sev.get(sev_name, 0)
                if count > 0:
                    emoji = self._SEVERITY_EMOJI.get(sev_name, "⚪")
                    lines.append(f"- {emoji} **{sev_name}:** {count}")
            lines.append("")
            lines.append("### Hallazgos")
            lines.append("")
            lines.append("| # | Severidad | Archivo | Línea | Tipo |")
            lines.append("|---|-----------|---------|-------|------|")
            for i, event in enumerate(events, start=1):
                emoji = self._SEVERITY_EMOJI.get(event.get("severity", "LOW"), "⚪")
                lines.append(
                    f"| {i} | {emoji} {event.get('severity')} "
                    f"| `{event.get('file_path')}` "
                    f"| {event.get('line_number')} "
                    f"| {event.get('leak_type')} |"
                )
        else:
            lines.append("✅ **Sin secretos filtrados detectados.** ¡Buen trabajo!")

        lines.append("")
        lines.append("---")
        lines.append("*Powered by LeakGuard SIEM™*")

        return "\n".join(lines)

    def _format_pr_comment(self, report: dict) -> str:
        """
        Formatea los resultados del escaneo como comentario markdown para el PR.

        Incluye encabezado con branding LeakGuard, estadísticas resumidas,
        tabla de hallazgos con emojis de severidad, y pie de página con
        enlace al proyecto.

        Args:
            report: Reporte de escaneo completo.

        Returns:
            Cadena markdown formateada para publicar como comentario.
        """
        metrics = report.get("metrics", {})
        events = report.get("events", [])
        sev = report.get("severity_breakdown", {})

        lines = [
            "## 🛡️ LeakGuard SIEM™ — Escaneo de Secretos",
            "",
            "<details>",
            "<summary>📊 <strong>Resumen del escaneo</strong></summary>",
            "",
            "| Métrica | Valor |",
            "|---------|-------|",
            f"| Archivos escaneados | **{metrics.get('files_scanned', 0)}** |",
            f"| Secretos detectados | **{metrics.get('active_leaks', 0)}** |",
            f"| Falsos positivos filtrados por IA | **{metrics.get('false_positives_filtered', 0)}** |",
            f"| Validaciones en vivo realizadas | **{metrics.get('live_validated', 0)}** |",
            "",
            "</details>",
            "",
        ]

        if metrics.get("active_leaks", 0) > 0:
            # Resumen de severidades
            sev_parts: List[str] = []
            for sev_name in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                count = sev.get(sev_name, 0)
                if count > 0:
                    emoji = self._SEVERITY_EMOJI.get(sev_name, "⚪")
                    sev_parts.append(f"{emoji} **{sev_name}:** {count}")
            if sev_parts:
                lines.append(" | ".join(sev_parts))
                lines.append("")

            # Tabla de hallazgos
            lines.append("### 🚨 Hallazgos")
            lines.append("")
            lines.append("| Severidad | Archivo | Línea | Tipo | Estado |")
            lines.append("|-----------|---------|-------|------|--------|")

            for event in events:
                emoji = self._SEVERITY_EMOJI.get(event.get("severity", "LOW"), "⚪")
                live = event.get("live_validation", "NO_VALIDADO")
                status_badge = {
                    "ACTIVO": "🔓 Activo",
                    "REVOCADO": "🔒 Revocado",
                    "INVÁLIDO": "❌ Inválido",
                    "NO_VALIDADO": "⏳ No validado",
                }.get(live, f"⏳ {live}")

                lines.append(
                    f"| {emoji} {event.get('severity')} "
                    f"| `{event.get('file_path')}` "
                    f"| {event.get('line_number')} "
                    f"| {event.get('leak_type')} "
                    f"| {status_badge} |"
                )

            lines.append("")

            # Detalle expandible por cada hallazgo
            lines.append("<details>")
            lines.append("<summary>🔍 <strong>Detalle de hallazgos y remediación</strong></summary>")
            lines.append("")

            for event in events:
                emoji = self._SEVERITY_EMOJI.get(event.get("severity", "LOW"), "⚪")
                lines.append(f"#### {emoji} `{event.get('pattern_name')}` en `{event.get('file_path')}:{event.get('line_number')}`")
                lines.append("")
                lines.append(f"- **Secreto (enmascarado):** `{event.get('masked_secret')}`")
                lines.append(f"- **Entropía de Shannon:** {event.get('entropy')} bits")
                lines.append(f"- **Confianza IA:** {event.get('confidence', 0):.0%}")
                lines.append(f"- **Análisis:** {event.get('ai_analysis', 'N/A')}")
                lines.append("")
                lines.append("**Pasos de remediación:**")
                lines.append("")
                remediation = event.get("remediation_steps", "")
                for rline in remediation.split("\n"):
                    lines.append(f"> {rline}")
                lines.append("")
                lines.append("---")
                lines.append("")

            lines.append("</details>")
        else:
            lines.append(
                "### ✅ ¡Sin secretos filtrados!\n\n"
                "No se detectaron secretos filtrados en los archivos modificados. "
                "¡Excelente trabajo manteniendo la seguridad del código! 🎉"
            )

        lines.append("")
        lines.append("---")
        lines.append(
            "*Powered by [LeakGuard SIEM™](https://github.com/topics/leakguard) "
            "— Motor de escaneo heurístico + IA con validación en vivo*"
        )

        return "\n".join(lines)

    # ────────────────────────────────────────────────────────────────────
    # Cliente HTTP para la API de GitHub
    # ────────────────────────────────────────────────────────────────────

    def _github_api_request(
        self, method: str, endpoint: str, data: Optional[dict] = None
    ) -> Any:
        """
        Realiza una solicitud autenticada a la API de GitHub.

        Gestiona automáticamente:
        - Autenticación con token (PAT o Installation Token).
        - Header ``User-Agent`` requerido por GitHub.
        - Rate limiting con reintento automático (hasta 1 reintento).
        - Serialización / deserialización JSON.

        Args:
            method: Método HTTP (``GET``, ``POST``, ``PATCH``, etc.).
            endpoint: Ruta del endpoint (p.ej. ``/repos/{owner}/{repo}/pulls``).
            data: Datos a enviar en el cuerpo de la solicitud (opcional).

        Returns:
            Respuesta deserializada de la API.

        Raises:
            urllib.error.HTTPError: Si la solicitud falla después de reintentos.
            RuntimeError: Si no hay token de autenticación configurado.
        """
        if not self.github_token:
            raise RuntimeError(
                "No se configuró GITHUB_TOKEN. "
                "Exporta la variable de entorno antes de usar la integración."
            )

        url = f"https://api.github.com{endpoint}"

        headers = {
            "Authorization": f"Bearer {self.github_token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "LeakGuard-SIEM/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }

        body = json.dumps(data).encode("utf-8") if data else None

        if body:
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=body, headers=headers, method=method)

        # Intentar hasta 2 veces (1 reintento) para rate limiting
        for attempt in range(2):
            try:
                with urllib.request.urlopen(req, timeout=15) as response:
                    response_body = response.read().decode("utf-8")
                    if not response_body:
                        return {}
                    return json.loads(response_body)
            except urllib.error.HTTPError as exc:
                if exc.code == 403 and attempt == 0:
                    # Rate limiting: verificar header Retry-After
                    retry_after = exc.headers.get("Retry-After")
                    wait = int(retry_after) if retry_after else 5
                    wait = min(wait, 60)  # Máximo 60 segundos de espera
                    print(f"[!] Rate limited por GitHub API — esperando {wait}s...")
                    time.sleep(wait)
                    continue
                # Re-lanzar si no es rate limiting o si ya reintentamos
                error_body = ""
                try:
                    error_body = exc.read().decode("utf-8", errors="replace")
                except Exception:
                    pass
                print(f"[!] GitHub API error {exc.code}: {error_body[:300]}")
                raise

        return {}

    # ────────────────────────────────────────────────────────────────────
    # Helpers internos
    # ────────────────────────────────────────────────────────────────────

    @staticmethod
    def _is_binary_extension(filename: str) -> bool:
        """
        Determina si un archivo debe ser ignorado según su extensión.

        Args:
            filename: Nombre o ruta del archivo.

        Returns:
            ``True`` si la extensión corresponde a un formato binario.
        """
        binary_exts = {
            ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
            ".woff", ".woff2", ".ttf", ".eot",
            ".pdf", ".zip", ".tar", ".gz", ".bz2", ".7z",
            ".exe", ".dll", ".so", ".dylib",
            ".mp3", ".mp4", ".avi", ".mov",
            ".pyc", ".pyo", ".class", ".jar",
        }
        _, ext = os.path.splitext(filename)
        return ext.lower() in binary_exts

    def _build_report(
        self,
        *,
        owner: str,
        repo: str,
        pr_number: Optional[int],
        head_sha: str,
        files_scanned: int,
        false_positives_count: int,
        verified_leaks: List[Dict[str, Any]],
        live_validated_count: int,
    ) -> dict:
        """
        Construye el diccionario de reporte final con formato compatible con ``server.py``.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            pr_number: Número del PR (puede ser ``None`` para push).
            head_sha: SHA del commit escaneado.
            files_scanned: Cantidad de archivos escaneados.
            false_positives_count: Cantidad de falsos positivos descartados.
            verified_leaks: Lista de fugas verificadas.
            live_validated_count: Cantidad de validaciones en vivo realizadas.

        Returns:
            Diccionario de reporte completo.
        """
        sev_counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        type_counts: Dict[str, int] = {
            "Cloud Credentials": 0,
            "Database Connection Strings": 0,
            "Private & Crypto Keys": 0,
            "API & SaaS Tokens": 0,
            "Authentication Tokens": 0,
        }

        for leak in verified_leaks:
            sev = leak.get("severity", "HIGH")
            if sev in sev_counts:
                sev_counts[sev] += 1

            ltype = leak.get("leak_type", "API & SaaS Tokens")
            if ltype in type_counts:
                type_counts[ltype] += 1
            else:
                type_counts["API & SaaS Tokens"] += 1

        risk_score = 0
        if sev_counts["CRITICAL"] > 0:
            risk_score = min(100, 80 + sev_counts["CRITICAL"] * 5)
        elif sev_counts["HIGH"] > 0:
            risk_score = min(79, 50 + sev_counts["HIGH"] * 5)
        elif sev_counts["MEDIUM"] > 0:
            risk_score = min(49, 20 + sev_counts["MEDIUM"] * 5)
        elif sev_counts["LOW"] > 0:
            risk_score = min(19, 5 + sev_counts["LOW"] * 2)

        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        target = f"{owner}/{repo}"
        if pr_number:
            target += f"#PR-{pr_number}"

        return {
            "timestamp": now,
            "target": target,
            "head_sha": head_sha,
            "metrics": {
                "files_scanned": files_scanned,
                "raw_candidates_detected": len(verified_leaks) + false_positives_count,
                "false_positives_filtered": false_positives_count,
                "active_leaks": len(verified_leaks),
                "live_validated": live_validated_count,
                "risk_score": risk_score,
            },
            "severity_breakdown": sev_counts,
            "leak_type_breakdown": type_counts,
            "events": verified_leaks,
        }

    def _empty_report(
        self, owner: str, repo: str, pr_number: int, head_sha: str
    ) -> dict:
        """
        Genera un reporte vacío cuando no hay archivos para escanear.

        Args:
            owner: Propietario del repositorio.
            repo: Nombre del repositorio.
            pr_number: Número del Pull Request.
            head_sha: SHA del commit HEAD.

        Returns:
            Diccionario de reporte vacío con métricas en cero.
        """
        return self._build_report(
            owner=owner,
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            files_scanned=0,
            false_positives_count=0,
            verified_leaks=[],
            live_validated_count=0,
        )
