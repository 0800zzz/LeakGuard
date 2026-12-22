import os
import re
import json
import urllib.request
from typing import Dict, Any

from src.scanner import mask_secret


def _has_word(text: str, words: str) -> bool:
    """Whole-word search where "_" separates words ("domain" is not "main")."""
    return re.search(rf"(?<![a-z])(?:{words})(?![a-z])", text) is not None


class AIDecisionEngine:
    """
    Cerebro de Inteligencia Artificial (AI Decision Engine) para LeakGuard.
    Evalúa candidatos brutos detectados por el scanner heurístico, analiza el contexto,
    elimina falsos positivos (como unit tests, ejemplos de documentación o mocks),
    y asigna la severidad SOC exacta junto con la remediación automatizada.
    """

    @staticmethod
    def evaluate_candidate(candidate: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evalúa un candidato individual utilizando Groq / Ollama o heurísticas avanzadas SOC.
        """
        groq_api_key = os.environ.get("GROQ_API_KEY", "").strip()
        ollama_model = os.environ.get("OLLAMA_MODEL", "").strip()

        try:
            if groq_api_key:
                return AIDecisionEngine._query_llm(
                    "https://api.groq.com/openai/v1",
                    os.environ.get("GROQ_MODEL") or "openai/gpt-oss-120b",
                    candidate, api_key=groq_api_key, timeout=15,
                )
            if ollama_model:
                host = os.environ.get("OLLAMA_HOST") or "http://localhost:11434"
                return AIDecisionEngine._query_llm(host.rstrip("/") + "/v1", ollama_model, candidate, timeout=60)
        except Exception as e:
            print(f"[!] LLM no disponible, se usan heurísticas locales: {e}")

        return AIDecisionEngine._soc_heuristic_analysis(candidate)

    @staticmethod
    def _soc_heuristic_analysis(candidate: Dict[str, Any]) -> Dict[str, Any]:
        raw = candidate.get("raw_match", "")
        ctx = candidate.get("context_snippet", "").lower()
        file_path = candidate.get("file_path", "").lower()
        entropy = candidate.get("entropy", 0.0)
        pattern_name = candidate.get("pattern_name", "")
        default_sev = candidate.get("default_severity", "HIGH")
        leak_type = candidate.get("leak_type", "API & SaaS Tokens")

        # 1. Reglas de Falsos Positivos típicos (Ruido)
        # Only the secret and its own line count: a nearby "example.com" must not hide a real leak.
        line = re.sub(r"example\.(?:com|org|net)", "", candidate.get("line_text", "").lower())
        fp_words = ["example", "sample", "dummy", "test_", "mock", "your_api_key", "your-secret",
                    "xxxxxxxx", "changeme", "fake"]
        fp_sequences = ["123456", "abcdef"]
        is_test_file = _has_word(file_path, "tests?|mocks?|fixtures?|examples?|docs?")
        has_fp_keyword = (any(kw in line or kw in raw.lower() for kw in fp_words)
                          or any(kw in raw.lower() for kw in fp_sequences))

        if has_fp_keyword or (is_test_file and entropy < 3.8):
            return {
                "is_false_positive": True,
                "severity": "LOW",
                "leak_type": leak_type,
                "confidence": 0.98,
                "ai_analysis": f"El candidato coincide con un patrón de prueba, documentación o mock (`{pattern_name}`). Descartado como falso positivo SOC.",
                "remediation_steps": "No se requiere acción. Es una variable de ejemplo o archivo de test en entorno no productivo."
            }

        # 2. Si no es falso positivo, evaluar severidad SOC y remediación
        masked_secret = mask_secret(raw)
        confidence = min(0.99, round(0.85 + (entropy / 20.0), 2))

        # Ajuste dinámico de severidad basado en contexto
        severity = default_sev
        if _has_word(ctx, "prod|production|productiva|live|master|main"):
            if severity in ["HIGH", "MEDIUM"]:
                severity = "CRITICAL"
        elif _has_word(ctx, "dev|development|staging|local|localhost"):
            if severity == "CRITICAL":
                severity = "HIGH"

        remediation = (
            f"1. Revocar inmediatamente las credenciales ({pattern_name}) desde la consola de administración.\n"
            f"2. Limpiar el historial de Git para purgar el secreto expuesto:\n"
            f"   `git filter-repo --path {os.path.basename(file_path)} --invert-paths`\n"
            f"3. Almacenar el nuevo secreto en una variable de entorno (`.env` con permisos 600) o en un gestor corporativo como AWS Secrets Manager / HashiCorp Vault."
        )

        analysis = (
            f"Posible fuga (entropía {entropy} bits). El secreto `{masked_secret}` fue encontrado "
            f"hardcodeado en `{os.path.basename(file_path)}` en la línea {candidate.get('line_number')}. "
            f"Este vector ({leak_type}) representa un riesgo inminente de compromiso no autorizado."
        )

        return {
            "is_false_positive": False,
            "severity": severity,
            "leak_type": leak_type,
            "confidence": confidence,
            "ai_analysis": analysis,
            "remediation_steps": remediation
        }

    @staticmethod
    def _query_llm(base_url: str, model: str, candidate: Dict[str, Any],
                   api_key: str = "", timeout: int = 15) -> Dict[str, Any]:
        """Ask any OpenAI-compatible API. The secret itself is never sent, only its masked form."""
        prompt = f"""
Eres el Analista de Ciberseguridad SOC Nivel 3 de LeakGuard. Evalúa si el siguiente secreto expuesto en código es una fuga real peligrosa o un falso positivo (prueba, ejemplo, mock, documentación).

Archivo: {candidate.get('file_path')} (Línea {candidate.get('line_number')})
Patrón detectado: {candidate.get('pattern_name')} ({candidate.get('leak_type')})
Entropía de Shannon: {candidate.get('entropy')}
Secreto (enmascarado): {mask_secret(candidate.get('raw_match', ''))}
Contexto del código:
{candidate.get('context_snippet')}

Devuelve EXCLUSIVAMENTE un objeto JSON válido (sin markdown ni texto adicional) con este formato exacto:
{{
  "is_false_positive": boolean,
  "severity": "CRITICAL" | "HIGH" | "MEDIUM" | "LOW",
  "leak_type": "{candidate.get('leak_type')}",
  "confidence": float (entre 0.0 y 1.0),
  "ai_analysis": "Explicación clara en 2 oraciones en español argentino sobre por qué es peligroso o falso positivo.",
  "remediation_steps": "Pasos concretos enumerados en español para solucionar o revocar la clave."
}}
"""
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
            "max_tokens": 2000
        }
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        req = urllib.request.Request(f"{base_url}/chat/completions", data=json.dumps(payload).encode("utf-8"), headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
            content = result["choices"][0]["message"]["content"].strip()
            # Limpiar posible markdown wrapper si Groq devuelve ```json ... ```
            if content.startswith("```"):
                content = re.sub(r"^```[a-zA-Z]*\n|\n```$", "", content).strip()
            verdict = json.loads(content)
            # An incomplete answer must fall back to the heuristics, not pass as a verdict.
            if (not isinstance(verdict, dict) or not isinstance(verdict.get("is_false_positive"), bool)
                    or verdict.get("severity") not in ("CRITICAL", "HIGH", "MEDIUM", "LOW")):
                raise ValueError("respuesta del modelo incompleta")
            return verdict
