import os
import re
import math
from typing import List, Dict, Any

def mask_secret(raw: str) -> str:
    """Show only the first and last four characters of a secret."""
    return raw[:4] + "*" * max(4, len(raw) - 8) + raw[-4:] if len(raw) > 8 else "****"


def risk_score(severity_counts: Dict[str, int]) -> int:
    """0-100 score driven by the worst severity present; 0 when nothing was found."""
    for severity, base, step, top in (
        ("CRITICAL", 80, 5, 100), ("HIGH", 50, 5, 79), ("MEDIUM", 20, 5, 49), ("LOW", 5, 2, 19)
    ):
        if severity_counts.get(severity, 0) > 0:
            return min(top, base + severity_counts[severity] * step)
    return 0


class RawScanner:
    """
    Motor Raw Regex & Shannon Entropy Scanner para LeakGuard.
    Escanea archivos o directorios buscando patrones sospechosos y mide la entropía
    para detectar candidatos brutos antes de ser evaluados por la Inteligencia Artificial.
    """

    PATTERNS = [
        # 1. Cloud Credentials
        {
            "name": "AWS IAM Access Key",
            "regex": re.compile(r'\b(AKIA[0-9A-Z]{16})\b'),
            "leak_type": "Cloud Credentials",
            "default_severity": "CRITICAL"
        },
        {
            "name": "AWS IAM Secret Key",
            "secret_group": 1,
            "regex": re.compile(r'(?i)aws_secret_access_key\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
            "leak_type": "Cloud Credentials",
            "default_severity": "CRITICAL"
        },
        {
            "name": "GCP Service Account Private Key ID",
            "secret_group": 1,
            "regex": re.compile(r'"private_key_id"\s*:\s*"([a-f0-9]{40})"'),
            "leak_type": "Cloud Credentials",
            "default_severity": "CRITICAL"
        },
        # 2. Database Connection Strings
        {
            "name": "Database Connection URI",
            "regex": re.compile(r'\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|oracle)://([^:\s\'"]+):([^@\s\'"]+)@([^/\s\'"]+)(?:/([^?\s\'"]*))?'),
            "leak_type": "Database Connection Strings",
            "default_severity": "HIGH"
        },
        # 3. Private & Crypto Keys
        {
            "name": "RSA / OpenSSH Private Key Block",
            "regex": re.compile(r'-----BEGIN (?:(?:RSA|OPENSSH|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----[\s\S]*?-----END (?:(?:RSA|OPENSSH|EC|DSA|ENCRYPTED) )?PRIVATE KEY-----'),
            "leak_type": "Private & Crypto Keys",
            "default_severity": "CRITICAL"
        },
        {
            "name": "PGP Private Key Block",
            "regex": re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----[\s\S]*?-----END PGP PRIVATE KEY BLOCK-----'),
            "leak_type": "Private & Crypto Keys",
            "default_severity": "HIGH"
        },
        # 4. API & SaaS Tokens
        {
            "name": "Stripe Live Secret Key",
            "regex": re.compile(r'\b(sk_live_[0-9a-zA-Z]{24,99})\b'),
            "leak_type": "API & SaaS Tokens",
            "default_severity": "HIGH"
        },
        {
            "name": "GitHub Personal Access Token / Fine-Grained Token",
            "regex": re.compile(r'\b(gh[pousr]_[A-Za-z0-9_]{36,255})\b'),
            "leak_type": "API & SaaS Tokens",
            "default_severity": "HIGH"
        },
        {
            "name": "Slack Bot / User Token",
            "regex": re.compile(r'\b(xox[pboafs]-(?:[0-9]{10,13}-){2,3}[0-9a-zA-Z]{24,34})\b'),
            "leak_type": "API & SaaS Tokens",
            "default_severity": "HIGH"
        },
        {
            "name": "Twilio API Key / Account SID with Auth Token",
            "secret_group": 1,
            "regex": re.compile(r'(?i)twilio[a-z_]*\s*[=:]\s*["\']([a-z0-9]{32})["\']'),
            "leak_type": "API & SaaS Tokens",
            "default_severity": "MEDIUM"
        },
        {
            "name": "OpenAI API Secret Key",
            "regex": re.compile(r'\b(sk-[a-zA-Z0-9]{20}T3BlbkFJ[a-zA-Z0-9]{20})\b|\b(sk-proj-[a-zA-Z0-9_-]{40,120})\b'),
            "leak_type": "API & SaaS Tokens",
            "default_severity": "HIGH"
        },
        # 5. Authentication Tokens
        {
            "name": "JWT Bearer Token",
            "regex": re.compile(r'\b(eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*)\b'),
            "leak_type": "Authentication Tokens",
            "default_severity": "LOW"
        }
    ]

    @staticmethod
    def calculate_entropy(data: str) -> float:
        """Calcula la entropía de Shannon para detectar cadenas aleatorias/criptográficas."""
        if not data:
            return 0.0
        entropy = 0.0
        for x in set(data):
            p_x = float(data.count(x)) / len(data)
            if p_x > 0:
                entropy += - p_x * math.log2(p_x)
        return round(entropy, 2)

    @classmethod
    def scan_text(cls, text: str, file_path: str) -> List[Dict[str, Any]]:
        """Scan the whole text at once, so multi-line secrets (private keys) match too."""
        found = []
        for pattern in cls.PATTERNS:
            for match in pattern["regex"].finditer(text):
                found.append((match.span(pattern.get("secret_group", 0)), pattern))
        found.sort(key=lambda item: item[0])

        # The context travels to the LLM and to reports, so no secret may survive in it.
        # Newlines are kept: line numbers must still match the original file.
        redacted = text
        for (start, end), _ in found:
            hidden = re.sub(r"[^\n]", "*", text[start:end])
            redacted = redacted[:start] + hidden + redacted[end:]
        redacted_lines = redacted.split("\n")

        candidates = []
        for (start, end), pattern in found:
            raw = text[start:end]
            line_number = text.count("\n", 0, start) + 1
            last_line = line_number + raw.count("\n")
            candidates.append({
                "file_path": file_path,
                "line_number": line_number,
                "pattern_name": pattern["name"],
                "leak_type": pattern["leak_type"],
                "default_severity": pattern["default_severity"],
                "raw_match": raw,
                "entropy": cls.calculate_entropy(raw),
                "line_text": redacted_lines[line_number - 1],
                "context_snippet": "\n".join(redacted_lines[max(0, line_number - 3):last_line + 2]),
            })
        return candidates

    @classmethod
    def scan_file(cls, file_path: str) -> List[Dict[str, Any]]:
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                return cls.scan_text(f.read(), file_path)
        except OSError as exc:
            print(f"[!] No se pudo leer {file_path}: {exc}")
            return []

    @classmethod
    def scan_directory(cls, target_dir: str) -> List[Dict[str, Any]]:
        all_candidates = []
        ignore_dirs = {'.git', 'node_modules', 'venv', '__pycache__', '.idea', 'dist', 'build'}
        ignore_exts = {'.png', '.jpg', '.jpeg', '.gif', '.ico', '.svg', '.woff', '.woff2', '.ttf', '.eot', '.pdf', '.zip', '.tar', '.gz'}

        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d not in ignore_dirs]
            for file in files:
                ext = os.path.splitext(file)[1].lower()
                if ext in ignore_exts:
                    continue
                file_path = os.path.join(root, file)
                all_candidates.extend(cls.scan_file(file_path))
        return all_candidates
