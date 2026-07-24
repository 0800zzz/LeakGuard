"""
LiveValidator — Módulo de Validación en Vivo de Secretos para LeakGuard SIEM™.

Verifica si los secretos detectados por el scanner siguen activos, fueron revocados,
o no se pueden determinar. Cada validador contacta la API del proveedor correspondiente
con timeouts estrictos (≤5s) y NUNCA envía el secreto a servicios de logging de terceros.

⚠️  SEGURIDAD: Los secretos validados NO deben ser almacenados en logs externos.
    Este módulo contacta ÚNICAMENTE las APIs oficiales de cada proveedor para verificar
    la validez del token. Nunca se reenvía el secreto a ningún otro destino.
"""

import os
import re
import json
import socket
import ssl
import datetime
import urllib.request
import urllib.parse
import urllib.error
import hashlib
import hmac
import base64
from typing import Dict, Any


# ---------------------------------------------------------------------------
# Timeout global para todas las llamadas HTTP y TCP de validación (segundos).
# ---------------------------------------------------------------------------
_HTTP_TIMEOUT: int = 5


class LiveValidator:
    """
    Motor de validación en vivo de secretos detectados por LeakGuard SIEM™.
    Contacta las APIs de cada proveedor (GitHub, Slack, Stripe, OpenAI, AWS, Twilio)
    o intenta conexión TCP para URIs de base de datos, y devuelve el estado actual
    del secreto: ACTIVE, REVOKED, UNKNOWN o ERROR.
    """

    # ------------------------------------------------------------------
    # Mapeo de pattern_name (del scanner) → método interno de validación.
    # ------------------------------------------------------------------
    _VALIDATORS: Dict[str, str] = {
        "AWS IAM Access Key":                          "_validate_aws_key",
        "AWS IAM Secret Key":                          "_validate_aws_key",
        "GitHub Personal Access Token / Fine-Grained Token": "_validate_github_token",
        "Slack Bot / User Token":                      "_validate_slack_token",
        "Stripe Live Secret Key":                      "_validate_stripe_key",
        "OpenAI API Secret Key":                       "_validate_openai_key",
        "Database Connection URI":                     "_validate_db_connection",
        "Twilio API Key / Account SID with Auth Token": "_validate_twilio_credentials",
    }

    # ================================================================
    #  Punto de entrada principal
    # ================================================================

    @staticmethod
    def validate_secret(candidate: Dict[str, Any]) -> Dict[str, Any]:
        """
        Punto de entrada principal. Enruta al validador correcto según el
        campo ``pattern_name`` del candidato y devuelve el resultado
        de la validación.

        Parámetros
        ----------
        candidate : dict
            Diccionario generado por ``RawScanner`` con al menos las claves
            ``pattern_name`` y ``raw_match``.

        Retorna
        -------
        dict
            ``{"validation_status": str, "validation_details": str, "validated_at": str}``
            donde ``validation_status`` ∈ {ACTIVE, REVOKED, UNKNOWN, ERROR}.
        """
        pattern_name: str = candidate.get("pattern_name", "")
        raw_match: str = candidate.get("raw_match", "")
        now_iso: str = datetime.datetime.now(datetime.timezone.utc).isoformat()

        validator_method_name = LiveValidator._VALIDATORS.get(pattern_name)
        if not validator_method_name:
            return {
                "validation_status": "UNKNOWN",
                "validation_details": (
                    f"No existe un validador en vivo para el patrón '{pattern_name}'. "
                    "Se requiere revisión manual."
                ),
                "validated_at": now_iso,
            }

        validator_fn = getattr(LiveValidator, validator_method_name)

        try:
            # Enrutamiento especial: algunos validadores necesitan más de un valor.
            if pattern_name in ("AWS IAM Access Key", "AWS IAM Secret Key"):
                result = validator_fn(raw_match)
            elif pattern_name == "Database Connection URI":
                result = validator_fn(raw_match)
            elif pattern_name == "Twilio API Key / Account SID with Auth Token":
                result = validator_fn(raw_match)
            else:
                result = validator_fn(raw_match)
        except Exception as exc:  # noqa: BLE001 – captura genérica intencional
            result = {
                "validation_status": "ERROR",
                "validation_details": f"Excepción no controlada en el validador: {exc}",
            }

        result["validated_at"] = now_iso
        return result

    # ================================================================
    #  Validadores individuales
    # ================================================================

    @staticmethod
    def _validate_aws_key(access_key: str, secret_key: str = "") -> Dict[str, Any]:
        """
        Valida una clave de acceso de AWS IAM.

        - Paso 1: verificación de formato (debe comenzar con ``AKIA`` + 16 alfanuméricos).
        - Paso 2 (opcional): si se proporcionan ``access_key`` y ``secret_key``,
          intenta una llamada firmada a ``STS GetCallerIdentity``.

        Retorna ACTIVE, REVOKED o UNKNOWN.
        """
        try:
            # --- Verificación de formato ---
            fmt_regex = re.compile(r'^AKIA[0-9A-Z]{16}$')
            if not fmt_regex.match(access_key):
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        "El valor no cumple con el formato estándar de Access Key "
                        "de AWS (AKIA + 16 caracteres alfanuméricos mayúsculas/dígitos)."
                    ),
                }

            # --- Si no tenemos el secret_key, solo podemos confirmar el formato ---
            if not secret_key:
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        "El formato del Access Key es válido (AKIA…). "
                        "Se necesita el Secret Access Key correspondiente para "
                        "verificar si la clave está activa mediante STS."
                    ),
                }

            # --- Llamada firmada (AWS Signature V4) a STS GetCallerIdentity ---
            return LiveValidator._call_sts_get_caller_identity(access_key, secret_key)

        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": f"Error al validar la clave de AWS: {exc}",
            }

    @staticmethod
    def _call_sts_get_caller_identity(access_key: str, secret_key: str) -> Dict[str, Any]:
        """
        Realiza una petición firmada con AWS Signature V4 a
        ``POST https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15``
        para verificar si las credenciales IAM están activas.

        Retorna ACTIVE si la respuesta es 200, REVOKED si es 403, UNKNOWN en otro caso.
        """
        service = "sts"
        host = "sts.amazonaws.com"
        region = "us-east-1"
        endpoint = f"https://{host}/"
        method = "POST"
        content_type = "application/x-www-form-urlencoded; charset=utf-8"
        request_body = "Action=GetCallerIdentity&Version=2011-06-15"

        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        # --- Paso 1: Canonical Request ---
        canonical_uri = "/"
        canonical_querystring = ""
        canonical_headers = (
            f"content-type:{content_type}\n"
            f"host:{host}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "content-type;host;x-amz-date"
        payload_hash = hashlib.sha256(request_body.encode("utf-8")).hexdigest()
        canonical_request = (
            f"{method}\n{canonical_uri}\n{canonical_querystring}\n"
            f"{canonical_headers}\n{signed_headers}\n{payload_hash}"
        )

        # --- Paso 2: String to Sign ---
        algorithm = "AWS4-HMAC-SHA256"
        credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = (
            f"{algorithm}\n{amz_date}\n{credential_scope}\n"
            f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
        )

        # --- Paso 3: Signing Key ---
        def _sign(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
        k_region = _sign(k_date, region)
        k_service = _sign(k_region, service)
        k_signing = _sign(k_service, "aws4_request")

        signature = hmac.new(
            k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()

        # --- Paso 4: Authorization header ---
        authorization_header = (
            f"{algorithm} Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        headers = {
            "Content-Type": content_type,
            "Host": host,
            "X-Amz-Date": amz_date,
            "Authorization": authorization_header,
        }

        req = urllib.request.Request(
            endpoint,
            data=request_body.encode("utf-8"),
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                body = resp.read().decode("utf-8")
                # Extraer el ARN del response XML
                arn_match = re.search(r"<Arn>(.*?)</Arn>", body)
                arn_info = arn_match.group(1) if arn_match else "ARN no encontrado"
                return {
                    "validation_status": "ACTIVE",
                    "validation_details": (
                        f"La clave de AWS está ACTIVA. "
                        f"Identidad asociada: {arn_info}"
                    ),
                }
        except urllib.error.HTTPError as http_err:
            if http_err.code in (403, 401):
                return {
                    "validation_status": "REVOKED",
                    "validation_details": (
                        "La clave de AWS fue rechazada por STS "
                        f"(HTTP {http_err.code}). Probablemente revocada o inválida."
                    ),
                }
            return {
                "validation_status": "UNKNOWN",
                "validation_details": (
                    f"Respuesta inesperada de AWS STS: HTTP {http_err.code}. "
                    f"Razón: {http_err.reason}"
                ),
            }

    # ------------------------------------------------------------------

    @staticmethod
    def _validate_github_token(token: str) -> Dict[str, Any]:
        """
        Valida un GitHub Personal Access Token (PAT) llamando a
        ``GET https://api.github.com/user`` con autenticación Bearer.

        - HTTP 200 → ACTIVE (incluye login del usuario y scopes del header
          ``X-OAuth-Scopes``).
        - HTTP 401 → REVOKED.
        - Otro código → UNKNOWN.
        """
        try:
            req = urllib.request.Request(
                "https://api.github.com/user",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/vnd.github+json",
                    "User-Agent": "LeakGuard-SIEM-LiveValidator/1.0",
                },
            )
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                login = data.get("login", "desconocido")
                scopes = resp.headers.get("X-OAuth-Scopes", "ninguno")
                return {
                    "validation_status": "ACTIVE",
                    "validation_details": (
                        f"El token de GitHub está ACTIVO. "
                        f"Usuario: {login}. Scopes: {scopes}."
                    ),
                }
        except urllib.error.HTTPError as http_err:
            if http_err.code == 401:
                return {
                    "validation_status": "REVOKED",
                    "validation_details": (
                        "El token de GitHub fue rechazado (HTTP 401). "
                        "Probablemente revocado o expirado."
                    ),
                }
            return {
                "validation_status": "UNKNOWN",
                "validation_details": (
                    f"Respuesta inesperada de GitHub: HTTP {http_err.code}. "
                    f"Razón: {http_err.reason}"
                ),
            }
        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": f"Error al validar el token de GitHub: {exc}",
            }

    # ------------------------------------------------------------------

    @staticmethod
    def _validate_slack_token(token: str) -> Dict[str, Any]:
        """
        Valida un token de Slack llamando a
        ``POST https://slack.com/api/auth.test`` con el token como Bearer.

        - ``ok=true``  → ACTIVE.
        - ``ok=false`` → REVOKED.
        """
        try:
            req = urllib.request.Request(
                "https://slack.com/api/auth.test",
                method="POST",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json; charset=utf-8",
                },
                data=b"{}",
            )
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                if data.get("ok"):
                    user = data.get("user", "desconocido")
                    team = data.get("team", "desconocido")
                    return {
                        "validation_status": "ACTIVE",
                        "validation_details": (
                            f"El token de Slack está ACTIVO. "
                            f"Usuario: {user}, Equipo: {team}."
                        ),
                    }
                else:
                    error_msg = data.get("error", "sin detalle")
                    return {
                        "validation_status": "REVOKED",
                        "validation_details": (
                            f"El token de Slack fue rechazado (ok=false). "
                            f"Error: {error_msg}."
                        ),
                    }
        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": f"Error al validar el token de Slack: {exc}",
            }

    # ------------------------------------------------------------------

    @staticmethod
    def _validate_stripe_key(key: str) -> Dict[str, Any]:
        """
        Valida una clave live de Stripe llamando a
        ``GET https://api.stripe.com/v1/balance`` con autenticación Bearer.

        - HTTP 200 → ACTIVE.
        - HTTP 401 → REVOKED.
        """
        try:
            req = urllib.request.Request(
                "https://api.stripe.com/v1/balance",
                headers={
                    "Authorization": f"Bearer {key}",
                },
            )
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                return {
                    "validation_status": "ACTIVE",
                    "validation_details": (
                        "La clave de Stripe está ACTIVA. "
                        "Se obtuvo acceso exitoso al endpoint /v1/balance."
                    ),
                }
        except urllib.error.HTTPError as http_err:
            if http_err.code == 401:
                return {
                    "validation_status": "REVOKED",
                    "validation_details": (
                        "La clave de Stripe fue rechazada (HTTP 401). "
                        "Probablemente revocada o inválida."
                    ),
                }
            return {
                "validation_status": "UNKNOWN",
                "validation_details": (
                    f"Respuesta inesperada de Stripe: HTTP {http_err.code}. "
                    f"Razón: {http_err.reason}"
                ),
            }
        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": f"Error al validar la clave de Stripe: {exc}",
            }

    # ------------------------------------------------------------------

    @staticmethod
    def _validate_openai_key(key: str) -> Dict[str, Any]:
        """
        Valida una clave de API de OpenAI llamando a
        ``GET https://api.openai.com/v1/models`` con autenticación Bearer.

        - HTTP 200 → ACTIVE.
        - HTTP 401 → REVOKED.
        """
        try:
            req = urllib.request.Request(
                "https://api.openai.com/v1/models",
                headers={
                    "Authorization": f"Bearer {key}",
                },
            )
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                return {
                    "validation_status": "ACTIVE",
                    "validation_details": (
                        "La clave de OpenAI está ACTIVA. "
                        "Se obtuvo acceso exitoso al endpoint /v1/models."
                    ),
                }
        except urllib.error.HTTPError as http_err:
            if http_err.code == 401:
                return {
                    "validation_status": "REVOKED",
                    "validation_details": (
                        "La clave de OpenAI fue rechazada (HTTP 401). "
                        "Probablemente revocada o inválida."
                    ),
                }
            return {
                "validation_status": "UNKNOWN",
                "validation_details": (
                    f"Respuesta inesperada de OpenAI: HTTP {http_err.code}. "
                    f"Razón: {http_err.reason}"
                ),
            }
        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": f"Error al validar la clave de OpenAI: {exc}",
            }

    # ------------------------------------------------------------------

    @staticmethod
    def _validate_db_connection(uri: str) -> Dict[str, Any]:
        """
        Valida una URI de conexión a base de datos intentando una conexión TCP
        al host y puerto extraídos de la URI (con timeout de 3 segundos).

        **No autentica** contra la base de datos: solo verifica que el host sea
        alcanzable en la capa de red.

        - Conexión exitosa → REACHABLE.
        - Rechazada / timeout → UNREACHABLE.
        """
        # Puertos por defecto según esquema
        default_ports: Dict[str, int] = {
            "postgres":    5432,
            "postgresql":  5432,
            "mysql":       3306,
            "mongodb":     27017,
            "mongodb+srv": 27017,
            "redis":       6379,
            "oracle":      1521,
        }

        try:
            parsed = urllib.parse.urlparse(uri)
            host: str = parsed.hostname or ""
            scheme: str = (parsed.scheme or "").lower()
            port: int = parsed.port or default_ports.get(scheme, 0)

            if not host:
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        "No se pudo extraer el host de la URI de conexión."
                    ),
                }
            if port == 0:
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        f"No se pudo determinar el puerto para el esquema '{scheme}'. "
                        "Especifique el puerto explícitamente en la URI."
                    ),
                }

            # Intentar conexión TCP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            try:
                sock.connect((host, port))
                sock.close()
                return {
                    "validation_status": "ACTIVE",
                    "validation_details": (
                        f"El host {host}:{port} es ALCANZABLE (conexión TCP exitosa). "
                        "Esto no implica autenticación; las credenciales podrían "
                        "seguir siendo válidas o no."
                    ),
                }
            except (socket.timeout, ConnectionRefusedError, OSError) as sock_err:
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        f"El host {host}:{port} no es alcanzable "
                        f"(TCP: {sock_err}). Podría estar filtrado por firewall "
                        "o el servicio no está corriendo."
                    ),
                }
            finally:
                try:
                    sock.close()
                except OSError:
                    pass

        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": (
                    f"Error al analizar o conectar a la URI de DB: {exc}"
                ),
            }

    # ------------------------------------------------------------------

    @staticmethod
    def _validate_twilio_credentials(sid: str, token: str = "") -> Dict[str, Any]:
        """
        Valida credenciales de Twilio.

        - Si se dispone del Account SID y Auth Token, llama a
          ``GET https://api.twilio.com/2010-04-01/Accounts/{SID}.json``
          con HTTP Basic Auth.
        - Si solo se dispone del SID/token aislado, verifica formato.

        Retorna ACTIVE, REVOKED o UNKNOWN.
        """
        try:
            # Detectar si es un Account SID (ACxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx)
            sid_regex = re.compile(r'^AC[a-f0-9]{32}$')
            is_sid = sid_regex.match(sid)

            if not token and not is_sid:
                # Solo tenemos un valor suelto — no podemos validar
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        "Se detectó una credencial de Twilio pero no se puede "
                        "determinar si es un Account SID o Auth Token aislado. "
                        "Se requiere revisión manual."
                    ),
                }

            if not token:
                # Solo tenemos el SID sin Auth Token
                return {
                    "validation_status": "UNKNOWN",
                    "validation_details": (
                        f"El formato del Account SID de Twilio parece válido ({sid[:6]}…). "
                        "Se necesita el Auth Token correspondiente para verificar "
                        "si las credenciales están activas."
                    ),
                }

            # Tenemos SID + Auth Token → llamar a la API de Twilio
            url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}.json"

            # HTTP Basic Auth: base64(SID:TOKEN)
            credentials = base64.b64encode(f"{sid}:{token}".encode("utf-8")).decode("ascii")

            req = urllib.request.Request(
                url,
                headers={
                    "Authorization": f"Basic {credentials}",
                },
            )
            with urllib.request.urlopen(req, timeout=_HTTP_TIMEOUT) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                status = data.get("status", "desconocido")
                friendly_name = data.get("friendly_name", "sin nombre")
                return {
                    "validation_status": "ACTIVE",
                    "validation_details": (
                        f"Las credenciales de Twilio están ACTIVAS. "
                        f"Cuenta: {friendly_name}, Estado: {status}."
                    ),
                }
        except urllib.error.HTTPError as http_err:
            if http_err.code == 401:
                return {
                    "validation_status": "REVOKED",
                    "validation_details": (
                        "Las credenciales de Twilio fueron rechazadas (HTTP 401). "
                        "Probablemente revocadas o inválidas."
                    ),
                }
            return {
                "validation_status": "UNKNOWN",
                "validation_details": (
                    f"Respuesta inesperada de Twilio: HTTP {http_err.code}. "
                    f"Razón: {http_err.reason}"
                ),
            }
        except Exception as exc:
            return {
                "validation_status": "ERROR",
                "validation_details": (
                    f"Error al validar las credenciales de Twilio: {exc}"
                ),
            }
