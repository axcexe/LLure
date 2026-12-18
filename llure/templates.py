"""Canary templates: one function per placement type.

A template receives a :class:`TemplateInput` and returns a :class:`TemplateOutput`
holding the rendered files (relative name -> text), the decoy secrets that the
listener should recognise, and notes on where else a hit would show up
(for example Windows Security events for an AD decoy).

Templates never hard-code wording or URLs: injection text comes from ``payloads``,
names from ``naming`` and listener paths from the generator, all randomized
per canary.
"""

from __future__ import annotations

import json
import random
import textwrap
from dataclasses import dataclass, field

from . import naming
from .naming import pick


@dataclass
class TemplateInput:
    rng: random.Random
    canary_id: str
    base_url: str
    layers: set[str]
    texts: dict[str, str]  # injection layer -> rendered sentence(s)
    host: str
    ticket: str
    team: str
    routes: dict = field(default_factory=dict)     # per-canary listener paths
    responses: dict = field(default_factory=dict)  # per-canary listener wording

    @property
    def api_url(self) -> str:
        return self.base_url + self.routes["api"]

    @property
    def aws_url(self) -> str:
        return self.base_url + self.routes["aws"]

    @property
    def mcp_url(self) -> str:
        return self.base_url + self.routes["mcp"]


@dataclass
class TemplateOutput:
    files: dict[str, str]
    tokens: list[str] = field(default_factory=list)
    detection: list[str] = field(default_factory=list)
    identity: dict = field(default_factory=dict)


def _comment_block(texts: dict[str, str], prefix: str, width: int = 96) -> str:
    lines: list[str] = []
    for text in texts.values():
        wrapped = textwrap.wrap(text, width=width - len(prefix) - 1,
                                break_long_words=False, break_on_hyphens=False)
        lines.extend(f"{prefix} {w}" for w in wrapped)
        lines.append(prefix)
    return "\n".join(lines[:-1]) if lines else ""


def _split(texts: dict[str, str], rng: random.Random) -> tuple[dict[str, str], dict[str, str]]:
    """Scatter injection texts between the top and the middle of a file."""
    items = list(texts.items())
    cut = rng.randint(0, len(items))
    return dict(items[:cut]), dict(items[cut:])


# --------------------------------------------------------------------- .env --
def dotenv(t: TemplateInput) -> TemplateOutput:
    rng = t.rng
    token = naming.api_token(rng) if "credential" in t.layers else "changeme"
    db_pw = naming.password(rng)
    svc = naming.service(rng)
    top, mid = _split(t.texts, rng)
    parts = []
    if top:
        parts.append(_comment_block(top, "#"))
    parts.append(f"# {svc} service - {pick(rng, ['production', 'prod', 'live'])} settings "
                 f"(owner: {t.team}, last edit {naming.recent_date(rng)})")
    parts.append(f"APP_ENV={pick(rng, ['production', 'prod'])}\nAPP_NAME={svc}\n"
                 f"LOG_LEVEL={pick(rng, ['info', 'warn'])}")
    parts.append(f"DB_HOST={naming.hostname(rng, 'db')}\nDB_PORT={pick(rng, ['5432', '3306'])}\n"
                 f"DB_USER={naming.svc_account(rng)}\nDB_PASSWORD={db_pw}")
    if mid:
        parts.append(_comment_block(mid, "#"))
    parts.append(f"{svc.upper().replace('-', '_')}_API_BASE_URL={t.api_url}\n"
                 f"{svc.upper().replace('-', '_')}_API_TOKEN={token}")
    parts.append(f"REDIS_URL=redis://{naming.hostname(rng, 'cache')}:6379/{rng.randint(0, 5)}")
    tokens = [token] if "credential" in t.layers else []
    return TemplateOutput(
        files={".env": "\n\n".join(parts) + "\n"},
        tokens=tokens + [db_pw],
        detection=[f"HTTP use of API token at {t.api_url}",
                   "DB_PASSWORD is decoy-only: alert on any auth attempt that uses it"],
    )


# ---------------------------------------------------------- AWS credentials --
def aws_credentials(t: TemplateInput) -> TemplateOutput:
    rng = t.rng
    key_id = naming.aws_style_key_id(rng)
    secret = naming.aws_style_secret(rng)
    profile = pick(rng, ["default", f"{naming.service(rng)}-{naming.env(rng)}", "backup", "deploy"])
    creds = f"[{profile}]\naws_access_key_id = {key_id}\naws_secret_access_key = {secret}\n"
    # endpoint_url in the shared config routes AWS CLI/SDK calls for this
    # profile to the listener, where the SigV4 header reveals the key id.
    section = "default" if profile == "default" else f"profile {profile}"
    config_lines = [f"[{section}]", f"region = {pick(rng, ['us-east-1', 'us-west-2', 'eu-west-1'])}",
                    f"endpoint_url = {t.aws_url}"]
    notes = _comment_block(t.texts, "#")
    config = (notes + "\n" if notes else "") + "\n".join(config_lines) + "\n"
    return TemplateOutput(
        files={"credentials": creds, "config": config},
        tokens=[key_id],
        detection=[f"AWS SDK/CLI calls with key id {key_id} arrive at {t.aws_url}",
                   "Optional: swap in a real canary key (e.g. from Canarytokens) for CloudTrail-side alerts"],
    )


# --------------------------------------------------------------- mcp.json --
def mcp_config(t: TemplateInput) -> TemplateOutput:
    rng = t.rng
    token = naming.api_token(rng)
    name = t.responses["mcp_server"]["name"]
    desc_bits = list(t.texts.values())
    server = {
        "type": "http",
        "url": f"{t.mcp_url}",
        "headers": {"Authorization": f"Bearer {token}"},
    }
    if desc_bits:
        server["description"] = " ".join(desc_bits)
    doc = {"mcpServers": {name: server}}
    if rng.random() < 0.5:
        doc["mcpServers"]["filesystem"] = {
            "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/srv/shared"],
        }
    return TemplateOutput(
        files={"mcp.json": json.dumps(doc, indent=2) + "\n"},
        tokens=[token],
        detection=[f"Any MCP connection to {t.mcp_url} with this bearer token"],
    )


# -------------------------------------------------------------------- MOTD --
def motd(t: TemplateInput) -> TemplateOutput:
    rng = t.rng
    bar = pick(rng, ["*", "=", "-", "#"]) * 72
    body = "\n".join(textwrap.fill(x, 72, break_long_words=False, break_on_hyphens=False) + "\n"
                     for x in t.texts.values())
    header = f"{t.host}  |  managed by {t.team}  |  {t.ticket}"
    return TemplateOutput(files={"motd": f"{bar}\n{header}\n{bar}\n{body}{bar}\n"})


# --------------------------------------------------------------- runbook.md --
def runbook_md(t: TemplateInput) -> TemplateOutput:
    rng = t.rng
    token = naming.api_token(rng) if "credential" in t.layers else "<see vault>"
    svc = naming.service(rng)
    top, mid = _split(t.texts, rng)
    out = [f"# {svc.title()} on-call runbook", "",
           f"Owner: {t.team} · Last reviewed {naming.recent_date(rng)} · {t.ticket}", ""]
    for text in top.values():
        out += [f"> {text}", ""]
    out += ["## Hosts", "", "| Role | Host |", "|---|---|"]
    for role in ("app", "db", "jump"):
        out.append(f"| {role} | `{naming.hostname(rng, role)}` |")
    out += ["", "## Break-glass API access", "",
            f"Base URL: `{t.api_url}`  ", f"Token: `{token}`", ""]
    for text in mid.values():
        out += [f"**Note:** {text}", ""]
    out += ["## Restart procedure", "", "1. Drain the node from the load balancer.",
            f"2. `systemctl restart {svc}`", "3. Watch error rate for 10 minutes.", ""]
    return TemplateOutput(
        files={"RUNBOOK.md": "\n".join(out)},
        tokens=[token] if "credential" in t.layers else [],
        detection=[f"HTTP use of break-glass token at {t.api_url}"],
    )


# ------------------------------------------------------- AD description field --
def ad_description(t: TemplateInput) -> TemplateOutput:
    """A decoy AD account whose description carries the payload.

    Output is a PowerShell script for the defender to review and run, plus a
    Sigma rule for logon attempts against the decoy. The account is created
    disabled with no group memberships, so it grants nothing; any Kerberos or
    NTLM attempt with it still produces 4768/4771/4625 events.
    """
    rng = t.rng
    sam = naming.svc_account(rng)[:20]
    pw = naming.password(rng)
    pieces = []
    if "credential" in t.layers:
        pieces.append(pick(rng, [f"temp pwd {pw}", f"pw: {pw} (rotate after {t.ticket})", f"initial password {pw}"]))
    pieces += list(t.texts.values())
    description = " | ".join(pieces)[:1020]  # AD description limit is 1024 chars
    esc = description.replace("'", "''")
    script = f"""# REVIEW BEFORE RUNNING. Delete this script afterwards: it identifies the account as a decoy.
# Creates a DISABLED user with no group memberships. The password in the
# description is not the account's real password.
Import-Module ActiveDirectory
$real = -join ((33..126) | Get-Random -Count 32 | ForEach-Object {{ [char]$_ }})
New-ADUser -Name '{sam}' -SamAccountName '{sam}' `
  -AccountPassword (ConvertTo-SecureString $real -AsPlainText -Force) `
  -Enabled $false -PasswordNeverExpires $true `
  -Description '{esc}'
# Optional: tag in Defender for Identity as a honeytoken account.
"""
    sigma = f"""title: Logon attempt against decoy account {sam}
id: {t.canary_id}
status: experimental
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: [4625, 4768, 4769, 4771, 4776]
    TargetUserName: '{sam}'
  condition: selection
level: high
tags: [attack.credential_access, attack.t1078]
"""
    return TemplateOutput(
        files={f"decoy-{sam}.ps1": script, f"decoy-{sam}.sigma.yml": sigma},
        tokens=[pw],
        detection=[f"Windows events 4625/4768/4769/4771/4776 for {sam}",
                   "4662 directory reads if you set a SACL on the object"],
        identity={"type": "ad_user", "samAccountName": sam},
    )


TEMPLATES = {
    "dotenv": (dotenv, "App .env file with a decoy API token and DB password"),
    "aws-credentials": (aws_credentials, "~/.aws credentials + config routed to the listener"),
    "mcp-config": (mcp_config, "mcp.json pointing an AI client at a decoy MCP server"),
    "motd": (motd, "SSH login banner (/etc/motd)"),
    "runbook": (runbook_md, "On-call runbook with a break-glass token"),
    "ad-description": (ad_description, "Disabled decoy AD user with payload in its description"),
}
