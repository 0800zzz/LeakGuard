import os
import re
import math
from typing import List, Dict, Any

class RawScanner:
    """
    Motor Raw Regex & Shannon Entropy Scanner para LeakGuard SIEM™.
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
            "regex": re.compile(r'(?i)aws_secret_access_key\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
            "leak_type": "Cloud Credentials",
            "default_severity": "CRITICAL"
        },
        {
            "name": "GCP Service Account Private Key ID",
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
            "regex": re.compile(r'-----BEGIN (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----[\s\S]*?-----END (?:RSA|OPENSSH|EC|DSA) PRIVATE KEY-----'),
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
            "regex": re.compile(r'\b(xox[pboafs]-[0-9]{12}-[0-9]{12}-[0-9a-zA-Z]{24,32})\b'),
            "leak_type": "API & SaaS Tokens",
            "default_severity": "HIGH"
        },
        {
            "name": "Twilio API Key / Account SID with Auth Token",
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
    def scan_file(cls, file_path: str) -> List[Dict[str, Any]]:
        candidates = []
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
        except Exception:
            return candidates

        for line_idx, line_content in enumerate(lines, start=1):
            line_str = line_content.strip()
            # Escanear con cada regex de patrón conocido
            for pattern_info in cls.PATTERNS:
                for match in pattern_info["regex"].finditer(line_str):
                    secret_raw = match.group(0)
                    entropy = cls.calculate_entropy(secret_raw)
                    
                    # Contexto: 2 líneas antes y 2 líneas después
                    start_ctx = max(0, line_idx - 3)
                    end_ctx = min(len(lines), line_idx + 2)
                    context_snippet = "".join(lines[start_ctx:end_ctx])

                    candidates.append({
                        "file_path": file_path,
                        "line_number": line_idx,
                        "pattern_name": pattern_info["name"],
                        "leak_type": pattern_info["leak_type"],
                        "default_severity": pattern_info["default_severity"],
                        "raw_match": secret_raw,
                        "entropy": entropy,
                        "context_snippet": context_snippet
                    })
        return candidates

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
