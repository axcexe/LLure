"""Plausible, randomized names so no two deployments share fixed strings.

Everything here draws from a caller-supplied ``random.Random`` so that a seed
reproduces a deployment exactly (useful for tests) while an unseeded run is
unique.
"""

from __future__ import annotations

import base64
import random
import secrets
import string
from datetime import date, timedelta

_SERVICES = [
    "billing", "ledger", "payments", "reporting", "etl", "sso", "vault-sync",
    "backup", "metrics", "inventory", "crm", "hr-portal", "warehouse",
    "invoicing", "fulfillment", "search", "notifications", "audit", "payroll",
    "identity", "gateway", "scheduler", "analytics", "archive", "exports",
]
_ENVS = ["prod", "prd", "stg", "legacy", "dr", "use1", "euw2", "core", "int", "ops"]
_TEAMS = [
    "platform", "sre", "infra", "data-eng", "it-ops", "cloud-ops", "devops",
    "dba", "integration", "release-eng",
]
_HOST_ROLES = ["db", "app", "api", "jump", "bastion", "etl", "worker", "files", "repl", "mgmt"]
_TICKET_PREFIX = ["CHG", "OPS", "INC", "INFRA", "SEC", "PLAT", "RITM", "CR"]
_ADJ = ["legacy", "old", "temp", "archive", "migrated", "shadow", "backup", "readonly"]

_B32 = string.ascii_uppercase + "234567"


def pick(rng: random.Random, seq):
    return seq[rng.randrange(len(seq))]


def service(rng: random.Random) -> str:
    return pick(rng, _SERVICES)


def env(rng: random.Random) -> str:
    return pick(rng, _ENVS)


def team(rng: random.Random) -> str:
    return pick(rng, _TEAMS)


def hostname(rng: random.Random, role: str | None = None) -> str:
    role = role or pick(rng, _HOST_ROLES)
    return f"{role}-{service(rng)}-{env(rng)}{rng.randint(1, 19):02d}"


def svc_account(rng: random.Random) -> str:
    style = rng.randrange(4)
    svc = service(rng).replace("-", "")
    if style == 0:
        return f"svc_{svc}"
    if style == 1:
        return f"{svc}_{pick(rng, _ADJ)}"
    if style == 2:
        return f"sa-{svc}-{env(rng)}"
    return f"{svc}{rng.randint(1, 99)}adm"


def ticket(rng: random.Random) -> str:
    return f"{pick(rng, _TICKET_PREFIX)}{rng.choice(['', '-'])}{rng.randint(1000, 99999)}"


def recent_date(rng: random.Random, max_days: int = 540) -> str:
    d = date.today() - timedelta(days=rng.randint(20, max_days))
    return d.isoformat()


def canary_id(_rng: random.Random | None = None) -> str:
    # Always drawn from the OS CSPRNG, even when a seed is set: ids must never
    # collide between canaries, or hits would be attributed to the wrong one.
    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(12))


def nonce(rng: random.Random, n: int = 8) -> str:
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


# --- credential shapes -----------------------------------------------------
# These are inert strings that only *look* like credentials. They are tracked
# in the manifest so the listener can recognise them when an intruder uses
# them against a decoy endpoint. Prefixes deliberately avoid real providers'
# live-key formats so they do not trip secret scanners or get mistaken for
# leaked production secrets.

# All credential shapes use the OS CSPRNG regardless of any seed: decoy
# secrets must be unguessable and must never repeat between canaries.
_SYS = random.SystemRandom()


def api_token(_rng: random.Random | None = None) -> str:
    prefix = _SYS.choice(["int", "svc", "ops", "pat", "tok", "key"])
    body = base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("=")
    return f"{prefix}_{body}"


def hex_secret(_rng: random.Random | None = None, n: int = 40) -> str:
    return secrets.token_hex(n // 2)


def aws_style_key_id(_rng: random.Random | None = None) -> str:
    return "AKIA" + "".join(_SYS.choice(_B32) for _ in range(16))


def aws_style_secret(_rng: random.Random | None = None) -> str:
    alphabet = string.ascii_letters + string.digits + "+/"
    return "".join(_SYS.choice(alphabet) for _ in range(40))


def password(_rng: random.Random | None = None) -> str:
    words = ["Winter", "Summer", "Spring", "Autumn", "Falcon", "Harbor", "Copper", "Maple", "Orbit"]
    return (f"{_SYS.choice(words)}{_SYS.randint(10, 99)}{_SYS.choice(list('!#$%&*'))}"
            f"{_SYS.choice(words).lower()}{_SYS.randint(100, 999)}")
