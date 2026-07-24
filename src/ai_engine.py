import os
import re
import json
import urllib.request
from typing import Dict, Any, List

class AIDecisionEngine:
    """
    Cerebro de Inteligencia Artificial (AI Decision Engine) para LeakGuard SIEM™.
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
        ollama_host = os.environ.get("OLLAMA_HOST", "http://localhost:11434").strip()
        ollama_model = os.environ.get("OLLAMA_MODEL", "llama3:8b").strip()

        # Si existe clave de Groq, intentar clasificar con Groq API
        if groq_api_key:
            try:
                return AIDecisionEngine._query_groq(groq_api_key, candidate)
            except Exception as e:
                print(f"[!] Groq API fallback to SOC Heuristics: {e}")

        # Análisis Heurístico SOC de Alta Precisión (Cero Dependencias Externa / Instantáneo)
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
        false_positive_indicators = [
            "example", "sample", "dummy", "test_", "mock", "123456", "abcdef",
            "your_api_key", "your-secret", "xxxxxxxx", "changeme", "fake_key"
        ]
        is_test_file = any(kw in file_path for kw in ["test", "mock", "fixture", "example", "doc"])
        has_fp_keyword = any(kw in ctx or kw in raw.lower() for kw in false_positive_indicators)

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
        masked_secret = raw[:4] + "*" * (max(4, len(raw) - 8)) + raw[-4:] if len(raw) > 8 else "****"
        confidence = min(0.99, round(0.85 + (entropy / 20.0), 2))

        # Ajuste dinámico de severidad basado en contexto
        severity = default_sev
        if "prod" in ctx or "live" in ctx or "master" in ctx or "main" in ctx:
            if severity in ["HIGH", "MEDIUM"]:
                severity = "CRITICAL"
        elif "dev" in ctx or "staging" in ctx or "local" in ctx:
            if severity == "CRITICAL":
                severity = "HIGH"

        remediation = (
            f"1. Revocar inmediatamente las credenciales ({pattern_name}) desde la consola de administración.\n"
            f"2. Limpiar el historial de Git para purgar el secreto expuesto:\n"
            f"   `git filter-repo --path {os.path.basename(file_path)} --invert-paths`\n"
            f"3. Almacenar el nuevo secreto en una variable de entorno (`.env` con permisos 600) o en un gestor corporativo como AWS Secrets Manager / HashiCorp Vault."
        )

        analysis = (
            f"Fuga confirmada de alta entropía ({entropy} bits). El secreto `{masked_secret}` fue encontrado "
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
    def _query_groq(api_key: str, candidate: Dict[str, Any]) -> Dict[str, Any]:
        url = "https://api.groq.com/openai/v1/chat/completions"
        prompt = f"""
Eres el Analista de Ciberseguridad SOC Nivel 3 de LeakGuard SIEM™. Evalúa si el siguiente secreto expuesto en código es una fuga real peligrosa o un falso positivo (prueba, ejemplo, mock, documentación).

Archivo: {candidate.get('file_path')} (Línea {candidate.get('line_number')})
Patrón detectado: {candidate.get('pattern_name')} ({candidate.get('leak_type')})
Entropía de Shannon: {candidate.get('entropy')}
Secreto bruto detectado: {candidate.get('raw_match')}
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
            "model": "llama-3.3-70b-versatile",
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
            "max_tokens": 400
        }
        headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json"
        }
        req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), headers=headers)
        with urllib.request.urlopen(req, timeout=8) as response:
            result = json.loads(response.read().decode("utf-8"))
            content = result["choices"][0]["message"]["content"].strip()
            # Limpiar posible markdown wrapper si Groq devuelve ```json ... ```
            if content.startswith("```"):
                content = re.sub(r"^```[a-zA-Z]*\n|\n```$", "", content).strip()
            return json.loads(content)
