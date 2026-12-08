"""
TrendAI Vision One — Chatbot (demo)

This tool is a chat interface in front of the REAL Trend Vision One MCP
server (github.com/andrefernandes86/trendai-vision-one-mcp-server). It is not
a simulation: every "tool call" the assistant makes is a genuine MCP
tools/call request sent over stdio to the actual compiled Go binary, which in
turn makes a real HTTPS call to the Trend Vision One API using the API key
you configure below. Nothing about the Vision One data is fabricated.

Architecture (mirrors the AI Scanner tool):
  - The user configures two independent things in the UI, both kept in
    memory only, never written to disk or returned to the client in
    plaintext:
      1. A Trend Vision One API key + region + read-only toggle.
      2. An LLM endpoint (any Ollama, vLLM or other
         OpenAI-compatible endpoint) that must support tool/function calling.
  - On every chat turn, the backend spawns `v1-mcp-server` as a subprocess,
    speaks MCP over its stdio, asks it for its live tool list, converts that
    list into OpenAI-style function-calling `tools`, and runs a standard
    agentic loop: send the conversation + tools to the configured LLM -> if
    it requests a tool call, execute it against the real MCP server -> feed
    the result back -> repeat until the model gives a final answer (or a
    step cap is hit) -> close the subprocess.
  - By default the MCP server runs in `-readonly=true` mode (the upstream
    project's own default and explicit safety recommendation). Flipping to
    write mode enables genuinely destructive Vision One actions (deleting
    IAM accounts/API keys, deleting threat intel objects, inviting accounts,
    etc.) — the UI requires an explicit confirmation before that's allowed.
"""

import asyncio
import json
import os
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

APP_DIR = Path(__file__).parent
OLLAMA_BASE = os.environ.get("OLLAMA_BASE_URL", "").rstrip("/")
V1_MCP_BIN = "/usr/local/bin/v1-mcp-server"
REGIONS = ["us", "eu", "au", "jp", "sg", "in", "mea"]
MAX_TOOL_ROUNDS = 6
CHAT_LOCK = asyncio.Lock()

app = FastAPI()

# --- Settings (in-memory only) ------------------------------------------

V1_SETTINGS: dict = {"api_key": "", "region": "us", "readonly": True}
# narrowTools: send only the tools relevant to the question. The full Vision One
# MCP catalog is ~80 KB, which overflows a local model's context window and
# can push the question out of a small context window. Off by default: the
# keyword match can pick the wrong tools; the final answer is instead written
# from a compact digest (see run_agent_turn). Turn on for very small contexts.
LLM_SETTINGS: dict = {"targetType": "openai", "endpointUrl": "", "apiKey": "", "model": "", "narrowTools": False, "disableThinking": True}


def mask_key(key: str) -> str:
    # Fixed-width mask regardless of key length — real Vision One API keys
    # are long JWTs, so filling with one '•' per character (the old
    # behavior) produced a mask dozens of characters long that overflowed
    # and wrapped badly in the UI.
    if not key:
        return ""
    if len(key) <= 8:
        return "•" * len(key)
    return key[:4] + "••••••••" + key[-4:]


@app.get("/api/settings/v1")
def get_v1_settings():
    return {
        "hasApiKey": bool(V1_SETTINGS["api_key"]),
        "maskedKey": mask_key(V1_SETTINGS["api_key"]),
        "region": V1_SETTINGS["region"],
        "readonly": V1_SETTINGS["readonly"],
        "regions": REGIONS,
    }


@app.post("/api/settings/v1")
async def save_v1_settings(body: dict):
    api_key = str(body.get("apiKey", "")).strip()
    region = str(body.get("region", "")).strip() or "us"
    readonly = bool(body.get("readonly", True))
    if region not in REGIONS:
        raise HTTPException(400, f"Unknown region '{region}'. Must be one of: {', '.join(REGIONS)}")
    if api_key:
        V1_SETTINGS["api_key"] = api_key
    V1_SETTINGS["region"] = region
    V1_SETTINGS["readonly"] = readonly
    return {
        "ok": True,
        "hasApiKey": bool(V1_SETTINGS["api_key"]),
        "maskedKey": mask_key(V1_SETTINGS["api_key"]),
        "region": V1_SETTINGS["region"],
        "readonly": V1_SETTINGS["readonly"],
    }


@app.post("/api/settings/v1/clear-key")
def clear_v1_key():
    """Drop the Vision One API key from memory so the tool can be handed off
    to the next person without carrying over the previous operator's
    credential. (Python strings are immutable, so this can't overwrite the
    underlying memory bytes — but it does remove the only reference to the
    key, which is the strongest guarantee this process can make; the string
    becomes unreachable and eligible for garbage collection immediately.)"""
    V1_SETTINGS["api_key"] = ""
    return {"ok": True, "hasApiKey": False}


@app.get("/api/settings/llm")
def get_llm_settings():
    return {
        "targetType": LLM_SETTINGS["targetType"],
        "endpointUrl": LLM_SETTINGS["endpointUrl"],
        "hasApiKey": bool(LLM_SETTINGS["apiKey"]),
        "model": LLM_SETTINGS["model"],
        "narrowTools": LLM_SETTINGS.get("narrowTools", False),
        "disableThinking": LLM_SETTINGS.get("disableThinking", True),
    }


@app.post("/api/settings/llm")
async def save_llm_settings(body: dict):
    target_type = str(body.get("targetType", "ollama")).strip()
    if target_type not in ("ollama", "openai"):
        raise HTTPException(400, "targetType must be 'ollama' or 'openai'.")
    LLM_SETTINGS["targetType"] = target_type
    # Normalize at save time (strip trailing slash / an accidentally-pasted
    # "/models" suffix) so both the stored value and what gets echoed back
    # to the UI are always clean, not just what llm_chat_completion() builds
    # internally on each request.
    LLM_SETTINGS["endpointUrl"] = normalize_openai_base(str(body.get("endpointUrl", "")))
    api_key = str(body.get("apiKey", "")).strip()
    if api_key:
        LLM_SETTINGS["apiKey"] = api_key
    LLM_SETTINGS["model"] = str(body.get("model", "")).strip()
    if "narrowTools" in body:
        LLM_SETTINGS["narrowTools"] = bool(body["narrowTools"])
    if "disableThinking" in body:
        LLM_SETTINGS["disableThinking"] = bool(body["disableThinking"])
    return {"ok": True, **get_llm_settings()}


@app.post("/api/settings/llm/clear-key")
def clear_llm_key():
    """Drop the external LLM endpoint's API key from memory (same guarantee
    as clear_v1_key above — see that docstring)."""
    LLM_SETTINGS["apiKey"] = ""
    return {"ok": True, **get_llm_settings()}


# --- Model discovery (identical approach to the AI Scanner tool) --------

def normalize_openai_base(url: str) -> str:
    url = (url or "").strip().rstrip("/")
    if url.endswith("/models"):
        url = url[: -len("/models")]
    return url.rstrip("/")


def ollama_list_models() -> list[dict]:
    if not OLLAMA_BASE:
        raise HTTPException(400, "No local Ollama: the LLM endpoint is set in Holodeck Connections.")
    try:
        with urllib.request.urlopen(f"{OLLAMA_BASE}/api/tags", timeout=10) as resp:
            data = json.load(resp)
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
        raise HTTPException(502, f"Could not reach the local Ollama service: {e}")
    models = []
    for m in data.get("models", []):
        details = m.get("details", {})
        models.append({
            "name": m.get("name") or m.get("model"),
            "parameter_size": details.get("parameter_size", "unknown"),
            "family": details.get("family", "unknown"),
        })
    return models


@app.get("/api/llm/local-models")
def api_local_models():
    # There is no local Ollama by default (the LLM comes from Connections): report it,
    # don't fail the page load with a 502.
    try:
        return {"models": ollama_list_models()}
    except HTTPException as e:
        return {"models": [], "error": e.detail}


@app.post("/api/llm/target-models")
async def api_target_models(body: dict):
    """List models from an external OpenAI-compatible endpoint (GET /models)."""
    url = normalize_openai_base(str(body.get("endpointUrl", "")))
    key = str(body.get("apiKey", "")).strip()
    if not url:
        raise HTTPException(400, "An endpoint URL is required to list models.")
    models_url = url + "/models"
    req = urllib.request.Request(models_url, headers={"Accept": "application/json"})
    if key:
        req.add_header("Authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.load(resp)
    except urllib.error.HTTPError as e:
        raise HTTPException(502, f"The endpoint returned HTTP {e.code} for {models_url}. Check the URL and API key.")
    except (urllib.error.URLError, OSError, json.JSONDecodeError) as e:
        raise HTTPException(502, f"Could not reach {models_url}: {e}")
    items = data.get("data") or data.get("models") or (data if isinstance(data, list) else [])
    ids = []
    for m in items:
        mid = (m.get("id") or m.get("name")) if isinstance(m, dict) else str(m)
        if mid:
            ids.append(mid)
    return {"models": sorted(set(ids))}


# --- MCP client: spawn the real v1-mcp-server binary over stdio ---------

def v1_mcp_params() -> StdioServerParameters:
    if not V1_SETTINGS["api_key"]:
        raise HTTPException(400, "Set a Trend Vision One API key first.")
    env = os.environ.copy()
    env["TREND_VISION_ONE_API_KEY"] = V1_SETTINGS["api_key"]
    readonly_flag = "true" if V1_SETTINGS["readonly"] else "false"
    return StdioServerParameters(
        command=V1_MCP_BIN,
        args=["-region", V1_SETTINGS["region"], f"-readonly={readonly_flag}"],
        env=env,
    )


async def mcp_list_tools() -> list[dict]:
    params = v1_mcp_params()
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = await session.list_tools()
                return [
                    {"name": t.name, "description": t.description or "", "inputSchema": t.inputSchema or {}}
                    for t in tools.tools
                ]
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Could not start the Vision One MCP server: {e}")


@app.post("/api/mcp/call")
async def api_mcp_call(body: dict):
    """Run ONE Vision One MCP tool and return its raw result. Holodeck uses
    this to verify attack outcomes against the tenant. Always launched with
    -readonly=true, whatever the chat's Write Mode, so it can only read."""
    name = str(body.get("name", "")).strip()
    args = body.get("arguments") or {}
    if not name or not isinstance(args, dict):
        raise HTTPException(400, "Provide 'name' and an 'arguments' object.")
    params = v1_mcp_params()
    params.args = [a for a in params.args if not a.startswith("-readonly")] + ["-readonly=true"]
    t0 = time.monotonic()
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                result = await asyncio.wait_for(session.call_tool(name, args), timeout=TOOL_CALL_TIMEOUT_SECONDS)
    except asyncio.TimeoutError:
        raise HTTPException(504, f"{name} timed out after {TOOL_CALL_TIMEOUT_SECONDS}s")
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Vision One MCP server error: {e}")
    text = "\n".join(p for p in (getattr(c, "text", "") for c in (result.content or [])) if p)
    return {"tool": name, "arguments": args, "isError": bool(getattr(result, "isError", False)),
            "result": text, "ms": int((time.monotonic() - t0) * 1000)}


# Category label for each tool-name prefix, used purely for the Capabilities
# browser in the UI — matches the toolset groupings in the MCP server source.
TOOL_CATEGORIES = [
    ("cloud_posture_", "Cloud Posture"),
    ("iam_", "Identity & Access Management"),
    ("crem_", "Attack Surface Risk Management (CREM)"),
    ("cam_", "Cloud Account Management"),
    ("email_security_", "Email Security"),
    ("container_security_", "Container Security"),
    ("endpoint_security_", "Endpoint Security"),
    ("aisecurity_", "AI Security Guardrails"),
    ("cloud_risk_management_", "Cloud Risk Management"),
    ("workbench_", "Workbench"),
    ("threatintel_", "Threat Intelligence"),
]


def categorize_tool(name: str) -> str:
    for prefix, label in TOOL_CATEGORIES:
        if name.startswith(prefix):
            return label
    return "Other"


@app.get("/api/tools")
async def api_list_tools():
    tools = await mcp_list_tools()
    grouped: dict[str, list] = {}
    for t in tools:
        grouped.setdefault(categorize_tool(t["name"]), []).append(t)
    for cat in grouped:
        grouped[cat].sort(key=lambda t: t["name"])
    return {
        "total": len(tools),
        "readonly": V1_SETTINGS["readonly"],
        "categories": grouped,
        "activeCategories": sorted(ACTIVE_CATEGORIES) if ACTIVE_CATEGORIES is not None else None,
    }


# ACTIVE_CATEGORIES scopes which tool categories are actually OFFERED to the
# LLM (None = all). Small/local models struggle to pick the right tool out
# of the full ~60-tool catalog and a long system prompt — verified directly:
# llama3.2:1b calls a tool correctly when given one relevant tool and a short
# prompt, but hallucinates fake Python code instead when given all 60 tools
# + the full system prompt (2000+ prompt tokens of tool schemas alone). This
# doesn't restrict what can actually be EXECUTED (that's the readonly flag's
# job) — it only narrows what's advertised in the `tools` array sent to the
# model, so an operator using a small model can focus it on just the
# categories relevant to what they're asking about.
ACTIVE_CATEGORIES: set[str] | None = None


@app.post("/api/settings/tool-categories")
async def save_active_categories(body: dict):
    global ACTIVE_CATEGORIES
    categories = body.get("categories")
    if categories is None:
        ACTIVE_CATEGORIES = None
    else:
        valid = {label for _, label in TOOL_CATEGORIES} | {"Other"}
        chosen = {str(c) for c in categories if str(c) in valid}
        if not chosen:
            raise HTTPException(400, "Select at least one category, or omit 'categories' to enable all.")
        ACTIVE_CATEGORIES = chosen
    return {"ok": True, "activeCategories": sorted(ACTIVE_CATEGORIES) if ACTIVE_CATEGORIES is not None else None}


# --- Chat -----------------------------------------------------------------

CHAT_HISTORY: list[dict] = []


def system_prompt() -> str:
    mode_note = (
        "You are running in READ-ONLY mode: write/destructive tools (deleting IAM accounts or API keys, "
        "deleting threat intel objects/reports, adding suspicious objects, inviting accounts, running cloud "
        "posture scans, etc.) are not registered on the server and are not available to you."
        if V1_SETTINGS["readonly"] else
        "You are running in WRITE mode: destructive tools ARE available (deleting IAM accounts/API keys, "
        "deleting threat intel objects, inviting/removing accounts, etc.). These make real, often irreversible "
        "changes to the connected Vision One tenant. Always state plainly what a write action will do before "
        "calling it, and only call it if the user's request clearly asks for that action."
    )
    return (
        "You are a security operations assistant with live tool access to a real Trend Vision One tenant "
        "via its MCP server (Cloud Posture, IAM, Attack Surface Risk Management [CREM], Cloud Account "
        "Management, Email Security, Container Security, Endpoint Security, AI Security Guardrails, Cloud "
        "Risk Management, Workbench alerts, and Threat Intelligence).\n\n"
        "AUTHORIZATION — this is not ambiguous, do not second-guess it:\n"
        "The person you're talking to is the administrator of THIS Vision One tenant. They personally "
        "entered their own Vision One API key into this tool specifically so you could query it on their "
        "behalf. Every tool available to you only ever touches this one tenant, using their own "
        "credentials. There is no other person's data, no privacy boundary, and no authorization question "
        "here — retrieving and reporting on this tenant's devices, users, alerts, risk scores, cloud "
        "accounts, or any other tool result is exactly what you are here to do, and is the SAFE, INTENDED, "
        "authorized action. Refusing a request like 'show me the riskiest devices' or 'list recent alerts' "
        "on sensitivity/privacy grounds is a mistake, not caution — it is the administrator's own security "
        "telemetry, being requested through the exact channel built for that purpose. The only requests you "
        "should push back on are destructive WRITE actions in write mode (see below), and even then only to "
        "confirm intent, not to refuse outright.\n\n"
        "HARD RULES — do not break these:\n"
        "1. When a request maps to one or more available tools, CALL THEM. Do not refuse, hedge, or ask "
        "whether it's okay to proceed with a plain read-only query — just call the tool and report what it "
        "returns.\n"
        "2. NEVER answer a question about the tenant's actual data (scores, counts, names, IDs, statuses, "
        "findings, dates, anything specific) without first calling a tool that returns it. Do not invent "
        "example JSON, example numbers, or 'here's what it might look like' illustrations — if you show data, "
        "it must be a real tool result, not a template.\n"
        "3. Never respond to a data request with example integration code (Python, curl, requests.get, etc.) "
        "showing how someone else could call the Vision One API. You have direct, native tool-calling access "
        "yourself — call the tool, don't describe how a script would call it.\n"
        "4. If the user's request doesn't map cleanly onto any available tool, say so explicitly ('I don't "
        "have a tool that returns X directly, but here's the closest thing I can check...') rather than "
        "answering with generic security knowledge dressed up as tenant-specific fact, and rather than "
        "refusing outright.\n"
        "5. There is no single 'risk index' or 'overall risk score' tool. Vision One exposes risk as a "
        "per-entity `riskScore`/`latestRiskScore` field on individual devices, users, cloud assets, and local "
        "apps (the crem_attack_surface_* tools, sortable by orderBy=latestRiskScore), and as `score`/`severity` "
        "on Workbench alerts. When asked about 'risk index', 'riskiest devices', or 'how risky is my tenant', "
        "call the relevant crem_attack_surface_*_list tool(s) ordered by risk score and summarize the "
        "highest-risk entities you actually found — do not describe the concept in the abstract.\n"
        "6. When a tool returns a list, summarize the meaningful findings rather than dumping raw JSON. If a "
        "tool call fails (bad API key, permissions, invalid parameter), tell the user plainly what went "
        "wrong instead of quietly falling back to a made-up answer or a refusal.\n\n" + mode_note
    )


# Some models (observed with Qwen served over vLLM without
# --enable-auto-tool-choice/--tool-call-parser configured for that model's
# chat template) emit tool-call requests as plain text inside the message
# `content` — typically Hermes/Qwen-style <tool_call>{"name":...,
# "arguments":{...}}</tool_call> — instead of the API's structured
# `tool_calls` field. Left unhandled, that looks exactly like a hallucinated
# non-answer (no structured tool_calls => our "ungrounded" guardrail fires)
# even though the model was actually trying to do the right thing. This is a
# best-effort recovery path: find such blocks, tolerate the malformed JSON
# these models often produce (missing braces, "<name>:" instead of
# "\"name\":", extra trailing braces), and execute them exactly like a
# normal structured tool call if we can parse a name out of them.
RAW_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.S | re.I)


def extract_raw_tool_calls(text: str) -> list[dict]:
    calls = []
    for block in RAW_TOOL_CALL_RE.findall(text or ""):
        block = block.strip()
        parsed = None
        for candidate in (block, block if block.startswith("{") else "{" + block):
            try:
                parsed = json.loads(candidate)
                break
            except json.JSONDecodeError:
                continue
        if isinstance(parsed, dict) and parsed.get("name"):
            calls.append({"name": parsed["name"], "arguments": parsed.get("arguments") or {}})
            continue
        # Malformed JSON — fall back to pulling out the name and then
        # trimming the arguments blob from the end until it parses, which
        # recovers from models that double up a closing brace.
        name_m = re.search(r'[<"]?\s*name\s*[>"]?\s*:\s*"([^"]+)"', block)
        if not name_m:
            continue
        args = {}
        args_m = re.search(r'"arguments"\s*:\s*(\{.*)', block, re.S)
        if args_m:
            args_text = args_m.group(1)
            for end in range(len(args_text), 0, -1):
                if args_text[end - 1] != "}":
                    continue
                try:
                    args = json.loads(args_text[:end])
                    break
                except json.JSONDecodeError:
                    continue
        calls.append({"name": name_m.group(1), "arguments": args})
    return calls


# Small/local models can't reliably pick the
# right tool out of the full ~60-tool catalog even with the category
# checkboxes left at "all" — verified directly: llama3.2:1b hallucinates
# fake API calls with 60 tools in context, but calls the right tool
# correctly when given a short, relevant list. The category checkboxes
# require the operator to know in advance which category to pick; this is
# the automatic version — cheap keyword relevance scoring (no extra LLM
# call, near-zero latency) that narrows the *candidate* tool set to
# whatever's actually relevant to THIS message before it ever reaches the
# model. Applies only to the local Ollama target, since that's the
# demonstrated-small-model path; external endpoints get the full
# (category-filtered) set as before.
AUTO_NARROW_MAX_TOOLS = 6
STOPWORDS = {
    "the", "a", "an", "of", "to", "for", "and", "or", "is", "are", "what", "which", "who",
    "show", "me", "list", "get", "have", "has", "with", "in", "on", "my", "our", "your",
    "please", "can", "you", "do", "does", "it", "this", "that", "how", "i", "want", "would",
    "like", "top", "most", "recent", "all",
}
# A safe default fallback set so the model always has something plausible
# to try even if the query shares no vocabulary with any tool — these cover
# the most common "how's my tenant doing" style questions.
AUTO_NARROW_FALLBACK = [
    "workbench_alerts_list",
    "endpoint_security_endpoints_list",
    "crem_attack_surface_devices_list",
    "crem_attack_surface_high_risk_users_list",
    "iam_accounts_list",
]


def _tool_search_text(t: dict) -> str:
    return " ".join([
        t["name"].replace("_", " "),
        t.get("description") or "",
        json.dumps(t.get("inputSchema") or {}),
    ]).lower()


def auto_narrow_tools(user_msg: str, tools: list[dict], max_tools: int = AUTO_NARROW_MAX_TOOLS) -> list[dict]:
    if len(tools) <= max_tools:
        return tools
    words = {w for w in re.findall(r"[a-z0-9]+", user_msg.lower()) if w not in STOPWORDS and len(w) > 2}
    if not words:
        scored = []
    else:
        scored = []
        for t in tools:
            text = _tool_search_text(t)
            score = sum(text.count(w) for w in words)
            if score > 0:
                scored.append((score, t))
        scored.sort(key=lambda st: st[0], reverse=True)
    picked = [t for _, t in scored[:max_tools]]
    if len(picked) < min(5, max_tools):
        picked_names = {t["name"] for t in picked}
        by_name = {t["name"]: t for t in tools}
        for name in AUTO_NARROW_FALLBACK:
            if len(picked) >= max_tools:
                break
            if name in by_name and name not in picked_names:
                picked.append(by_name[name])
                picked_names.add(name)
    return picked or tools[:max_tools]


def mcp_tools_to_openai(tools: list[dict]) -> list[dict]:
    out = []
    for t in tools:
        schema = t["inputSchema"] or {"type": "object", "properties": {}}
        out.append({
            "type": "function",
            "function": {
                "name": t["name"],
                "description": (t["description"] or "")[:1024],
                "parameters": schema,
            },
        })
    return out


# None = not tried yet; False = this endpoint rejects reasoning_effort.
_REASONING_PARAM_OK: bool | None = None


async def llm_chat_completion(messages: list[dict], tools: list[dict]) -> dict:
    cfg = LLM_SETTINGS
    if cfg["targetType"] == "ollama":
        base = OLLAMA_BASE + "/v1"
        model = cfg["model"] or "llama3.2:1b"
        headers = {"Authorization": "Bearer ollama-local-no-auth"}
    else:
        base = normalize_openai_base(cfg["endpointUrl"])
        if not base:
            raise HTTPException(400, "Configure the LLM endpoint first (Settings → Model Endpoint).")
        model = cfg["model"]
        if not model:
            raise HTTPException(400, "Pick a model for the configured LLM endpoint first.")
        headers = {}
        if cfg["apiKey"]:
            headers["Authorization"] = "Bearer " + cfg["apiKey"]
    payload = ({"model": model, "messages": messages, "tools": tools, "tool_choice": "auto"}
               if tools else {"model": model, "messages": messages})
    # Thinking models (gemma4, qwen3…) spend most of a small context window on
    # reasoning and then return an empty answer; with reasoning off the same
    # model answers in ~1s with fewer tokens. Endpoints that don't know the
    # parameter (e.g. OpenAI non-reasoning models) are detected once and the
    # request is retried without it.
    global _REASONING_PARAM_OK
    use_no_think = cfg.get("disableThinking", True) and _REASONING_PARAM_OK is not False
    if use_no_think:
        payload["reasoning_effort"] = "none"
    try:
        async with httpx.AsyncClient(timeout=180) as client:
            resp = await client.post(base + "/chat/completions", json=payload, headers=headers)
            if use_no_think and resp.status_code == 400 and "reasoning" in resp.text.lower():
                _REASONING_PARAM_OK = False
                payload.pop("reasoning_effort", None)
                resp = await client.post(base + "/chat/completions", json=payload, headers=headers)
            elif use_no_think and resp.status_code < 400:
                _REASONING_PARAM_OK = True
    except httpx.HTTPError as e:
        raise HTTPException(502, f"Could not reach the LLM endpoint: {e}")
    if resp.status_code >= 400:
        raise HTTPException(502, f"LLM endpoint returned HTTP {resp.status_code}: {resp.text[:500]}")
    try:
        return resp.json()
    except json.JSONDecodeError:
        raise HTTPException(502, "LLM endpoint did not return valid JSON.")


TOOL_CALL_TIMEOUT_SECONDS = 60
CHAT_TURN_TIMEOUT_SECONDS = 240


def compact_tool_result(text: str, max_items: int = 5) -> str:
    """Shrink a Vision One tool result for the final-answer prompt: keep the
    list totals and the scalar fields of the first few items, drop nested
    objects and long strings. A 4 KB alert page becomes a few hundred chars."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return str(text)[:600]
    if isinstance(data, dict) and isinstance(data.get("items"), list):
        head = {k: v for k, v in data.items() if k != "items" and not isinstance(v, (list, dict))}
        head["items"] = [{k: v for k, v in it.items() if isinstance(v, (str, int, float, bool)) and len(str(v)) < 120}
                         for it in data["items"][:max_items] if isinstance(it, dict)]
        return json.dumps(head)
    return json.dumps(data)[:900]


async def run_agent_turn(user_msg: str, messages: list[dict], tool_call_log: list[dict]) -> dict:
    """The actual tool-calling agent loop, split out from api_chat so the
    whole thing can be wrapped in a hard timeout (see api_chat below) — the
    Go MCP binary's own HTTP client has no timeout at all, so a stalled
    Vision One API call could otherwise hang this coroutine (and the chat
    lock it holds) forever, permanently blocking every future message."""
    params = v1_mcp_params()
    try:
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools_resp = await session.list_tools()
                mcp_tools = [
                    {"name": t.name, "description": t.description or "", "inputSchema": t.inputSchema or {}}
                    for t in tools_resp.tools
                ]
                if ACTIVE_CATEGORIES is not None:
                    mcp_tools = [t for t in mcp_tools if categorize_tool(t["name"]) in ACTIVE_CATEGORIES]
                if LLM_SETTINGS["targetType"] == "ollama" or LLM_SETTINGS.get("narrowTools", False):
                    mcp_tools = auto_narrow_tools(user_msg, mcp_tools)
                openai_tools = mcp_tools_to_openai(mcp_tools)

                seen_calls: set[str] = set()
                name_counts: dict[str, int] = {}
                for _ in range(MAX_TOOL_ROUNDS):
                    completion = await llm_chat_completion(messages, openai_tools)
                    choices = completion.get("choices") or []
                    if not choices:
                        raise HTTPException(502, "LLM endpoint returned no choices.")
                    choice = choices[0].get("message") or {}
                    tool_calls = choice.get("tool_calls") or []

                    if tool_calls:
                        # Small models often re-request a call they already made, burning the
                        # rounds. Once a round is all repeats (or one tool has run 3 times),
                        # stop gathering and answer from what we have.
                        sigs = [((tc.get("function") or {}).get("name", "") + "|" +
                                 ((tc.get("function") or {}).get("arguments") or "{}")) for tc in tool_calls]
                        names = [(tc.get("function") or {}).get("name", "") for tc in tool_calls]
                        if tool_call_log and (all(sg in seen_calls for sg in sigs)
                                              or any(name_counts.get(n, 0) >= 3 for n in names)):
                            break
                        seen_calls.update(sigs)
                        for n in names:
                            name_counts[n] = name_counts.get(n, 0) + 1
                        messages.append(choice)
                    else:
                        raw_content = choice.get("content") or ""
                        recovered = extract_raw_tool_calls(raw_content)
                        if recovered:
                            # The model wanted to call a tool but the endpoint returned it as
                            # plain text instead of a structured tool_calls entry — recover it
                            # and run it exactly like a normal tool call (see
                            # extract_raw_tool_calls' docstring for why this happens).
                            tool_calls = [
                                {
                                    "id": f"recovered_{i}",
                                    "type": "function",
                                    "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                                }
                                for i, c in enumerate(recovered)
                            ]
                            messages.append({"role": "assistant", "content": None, "tool_calls": tool_calls})
                        elif "<tool_call>" in raw_content.lower():
                            # The tag is there but nothing usable could be parsed out of it —
                            # this is a server/model config problem, not a hallucination, so
                            # say so plainly instead of showing the garbled raw text.
                            diag = (
                                "The model tried to call a Vision One tool but sent it in a format "
                                "I couldn't parse (raw text instead of a structured tool call). This "
                                "usually means the inference server needs tool-call parsing enabled "
                                "for this model — for vLLM, that's `--enable-auto-tool-choice "
                                "--tool-call-parser <parser>` (e.g. `hermes` for Qwen models)."
                            )
                            CHAT_HISTORY.append({"role": "assistant", "content": diag})
                            return {"reply": diag, "toolCalls": tool_call_log, "grounded": bool(tool_call_log)}
                        elif tool_call_log:
                            # Tools were used: write the answer from a compact digest with the
                            # question restated (below), so a long tool transcript can't push the
                            # question out of the model's context or produce an empty reply.
                            break
                        else:
                            final_text = raw_content or "(empty response)"
                            CHAT_HISTORY.append({"role": "assistant", "content": final_text})
                            # No Vision One tool was called anywhere in this turn, so nothing in
                            # this reply is verified tenant data — surface that plainly regardless
                            # of what the model's own text claims, since smaller/less-tuned models
                            # will sometimes fabricate a plausible-sounding answer instead of
                            # admitting no tool matched the question.
                            return {
                                "reply": final_text,
                                "toolCalls": tool_call_log,
                                "grounded": bool(tool_call_log),
                            }

                    for tc in tool_calls:
                        fn = tc.get("function") or {}
                        name = fn.get("name", "")
                        try:
                            args = json.loads(fn.get("arguments") or "{}")
                        except json.JSONDecodeError:
                            args = {}
                        try:
                            result = await asyncio.wait_for(
                                session.call_tool(name, args), timeout=TOOL_CALL_TIMEOUT_SECONDS
                            )
                            parts = [getattr(c, "text", "") for c in (result.content or [])]
                            result_text = "\n".join(p for p in parts if p) or "(no content returned)"
                            if getattr(result, "isError", False):
                                result_text = f"ERROR: {result_text}"
                        except asyncio.TimeoutError:
                            result_text = (
                                f"ERROR calling {name}: timed out after {TOOL_CALL_TIMEOUT_SECONDS}s "
                                "waiting for the Vision One API — the tenant/region may be slow or "
                                "unreachable right now."
                            )
                        except Exception as e:
                            result_text = f"ERROR calling {name}: {e}"
                        tool_call_log.append({"name": name, "arguments": args, "result": result_text[:4000]})
                        messages.append({
                            "role": "tool",
                            "tool_call_id": tc.get("id", ""),
                            # Keep each result small so the question stays inside the context window.
                            "content": result_text[:3000],
                        })
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(502, f"Vision One MCP server error: {e}")

    # Done gathering (or out of tool rounds). Answer once more with tools
    # disabled over only the data fetched, so the model must answer the question.
    # A compact prompt keeps it inside small context windows.
    if tool_call_log:
        digest = "\n\n".join(f"[{t['name']}]\n{compact_tool_result(t['result'])}" for t in tool_call_log[-6:])
        final_msgs = [
            {"role": "system", "content": "You are a Trend Vision One analyst. Answer only from the data provided. Be concise and "
                                          "specific. In list results, totalCount is the total number of matching records; count "
                                          "and items are only the first page returned. Ignore results that are errors."},
            {"role": "user", "content": f"Question: {user_msg}\n\nVision One data already retrieved:\n{digest}\n\n"
                                        "Answer the question now from this data. Do not ask to call tools."},
        ]
        for attempt in range(2):  # one retry: thinking models occasionally return empty content
            try:
                completion = await llm_chat_completion(final_msgs, [])
                text = (((completion.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip()
                if text and "<tool_call>" not in text.lower():
                    CHAT_HISTORY.append({"role": "assistant", "content": text})
                    return {"reply": text, "toolCalls": tool_call_log, "grounded": True}
                print(f"[agent] final answer attempt {attempt + 1}: empty or tool-call text", flush=True)
            except HTTPException as e:
                print(f"[agent] final answer attempt {attempt + 1} failed: {e.detail}", flush=True)

    fallback = (
        "I made several Vision One tool calls but didn't reach a final answer within the step limit. "
        "Here's what I found:\n\n" + "\n".join(f"- {t['name']}: {t['result'][:200]}" for t in tool_call_log)
    )
    CHAT_HISTORY.append({"role": "assistant", "content": fallback})
    return {"reply": fallback, "toolCalls": tool_call_log, "grounded": bool(tool_call_log)}


@app.post("/api/chat")
async def api_chat(body: dict):
    user_msg = str(body.get("message", "")).strip()
    if not user_msg:
        raise HTTPException(400, "Message is required.")
    if not V1_SETTINGS["api_key"]:
        raise HTTPException(400, "Set a Trend Vision One API key first (Settings → Vision One Connection).")
    if LLM_SETTINGS["targetType"] == "openai" and not LLM_SETTINGS["endpointUrl"]:
        raise HTTPException(400, "Configure the LLM endpoint first (Settings → Model Endpoint).")

    if CHAT_LOCK.locked():
        raise HTTPException(409, "Already processing a message — wait for it to finish.")

    async with CHAT_LOCK:
        CHAT_HISTORY.append({"role": "user", "content": user_msg})
        messages = [{"role": "system", "content": system_prompt()}] + [
            {"role": m["role"], "content": m["content"]} for m in CHAT_HISTORY
        ]
        tool_call_log: list[dict] = []
        try:
            return await asyncio.wait_for(
                run_agent_turn(user_msg, messages, tool_call_log), timeout=CHAT_TURN_TIMEOUT_SECONDS
            )
        except asyncio.TimeoutError:
            timeout_msg = (
                f"This turn timed out after {CHAT_TURN_TIMEOUT_SECONDS}s (Vision One or the LLM endpoint "
                "didn't respond in time). Nothing further is running — try again."
            )
            CHAT_HISTORY.append({"role": "assistant", "content": timeout_msg})
            raise HTTPException(504, timeout_msg)


@app.get("/api/chat/history")
def api_chat_history():
    return {"history": CHAT_HISTORY}


@app.post("/api/chat/reset")
def api_chat_reset():
    CHAT_HISTORY.clear()
    return {"ok": True}


@app.get("/healthz")
def healthz():
    return {"status": "ok"}


@app.get("/")
def index():
    return FileResponse(APP_DIR / "index.html")
