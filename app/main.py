import json
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from app.config import BASE_DIR, DEFAULT_MODEL, YARA_RULES_DIR
from app.database import (
    create_case,
    get_case,
    get_stats,
    init_db,
    list_cases,
    mark_case_failed,
    update_case_result,
)
from app.services.llm_client import check_llm_health, run_triage

DEFAULT_FILE_PROMPT = (
    "You are a SOC Tier 1/2 Malware Analyst. Analyze the provided static file telemetry "
    "(hashes, entropy, PE info, YARA hits, strings). Do not invent indicators not present "
    "in the data. Map observed behaviors to MITRE ATT&CK and provide clear containment steps."
)

DEFAULT_LOG_PROMPT = (
    "You are a SOC Tier 1/2 Analyst. Analyze the provided Sysmon, Windows Event, or security "
    "logs. Identify suspicious processes, command lines, or network activity, map them to "
    "MITRE ATT&CK, and recommend containment steps."
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="Phylax", version="0.1.0", lifespan=lifespan)
templates = Jinja2Templates(directory=str(BASE_DIR / "app" / "templates"))


def _load_prompt(filename: str, fallback: str) -> str:
    path = BASE_DIR / "app" / "prompts" / filename
    if path.exists():
        text = path.read_text(encoding="utf-8").strip()
        if text:
            return text
    return fallback


def _count_yara_rules() -> int:
    if not YARA_RULES_DIR.exists():
        return 0
    return len(list(YARA_RULES_DIR.glob("*.yar"))) + len(list(YARA_RULES_DIR.glob("*.yara")))


async def _process_triage(case_id: int, prompt_file: str, fallback_prompt: str, telemetry_text: str, model: str):
    try:
        system_prompt = _load_prompt(prompt_file, fallback_prompt)
        report = await run_triage(system_prompt, telemetry_text, model=model)
        update_case_result(case_id, report.model_dump())
    except Exception as exc:
        mark_case_failed(case_id, str(exc))


@app.get("/", response_class=HTMLResponse)
async def dashboard(request: Request):
    online, models = await check_llm_health()
    cases = list_cases()
    stats = get_stats(yara_rule_count=_count_yara_rules())
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "ollama_online": online,
            "active_model": DEFAULT_MODEL,
            "models": models,
            "cases": cases,
            "stats": stats,
        },
    )


@app.get("/cases/{case_id}", response_class=HTMLResponse)
async def case_detail(request: Request, case_id: int):
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    online, models = await check_llm_health()
    return templates.TemplateResponse(
        request=request,
        name="case_detail.html",
        context={
            "ollama_online": online,
            "active_model": DEFAULT_MODEL,
            "models": models,
            "case": case,
        },
    )


@app.post("/api/v1/triage/file")
async def triage_file(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    model: str = Form(DEFAULT_MODEL),
):
    raw_bytes = await file.read()
    try:
        telemetry = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON file: {exc}")

    artifact_name = telemetry.get("filename") or file.filename or "unknown_artifact"
    yara_matches = telemetry.get("yara_matches") or []
    case_id = create_case(
        artifact_name=artifact_name,
        source_type="PE Telemetry",
        model_used=model,
        raw_telemetry=telemetry,
        yara_matches=yara_matches,
    )

    background_tasks.add_task(
        _process_triage,
        case_id,
        "file_triage.txt",
        DEFAULT_FILE_PROMPT,
        json.dumps(telemetry, indent=2),
        model,
    )
    return RedirectResponse(url=f"/cases/{case_id}", status_code=303)


@app.post("/api/v1/triage/logs")
async def triage_logs(
    background_tasks: BackgroundTasks,
    artifact_name: str = Form(...),
    raw_logs: str = Form(...),
    model: str = Form(DEFAULT_MODEL),
):
    case_id = create_case(
        artifact_name=artifact_name,
        source_type="Sysmon / Logs",
        model_used=model,
        raw_telemetry=raw_logs,
    )

    background_tasks.add_task(
        _process_triage,
        case_id,
        "log_triage.txt",
        DEFAULT_LOG_PROMPT,
        raw_logs,
        model,
    )
    return RedirectResponse(url=f"/cases/{case_id}", status_code=303)


@app.get("/api/v1/cases/{case_id}/export")
async def export_case_markdown(case_id: int):
    case = get_case(case_id)
    if not case or not case.get("report"):
        raise HTTPException(status_code=404, detail="Completed report not found")

    r = case["report"]
    iocs = "\n".join(f"- `{i}`" for i in r.get("key_indicators", [])) or "- None"
    mitre = "\n".join(
        f"| `{m['technique_id']}` | {m['name']} | {m['evidence']} |"
        for m in r.get("mitre_attack", [])
    ) or "| None | — | — |"
    steps = "\n".join(f"1. {s}" for s in r.get("containment_steps", [])) or "1. None"

    md = f"""# Phylax Triage Report — Case #{case['id']} ({case['artifact_name']})

**Verdict:** `{case['verdict']}` | **Risk Score:** `{case['risk_score']}/100` | **Model:** `{case['model_used']}`  
**Created:** {case['created_at']}

## Executive Summary
{r.get('executive_summary', '')}

## Extracted IOCs
{iocs}

## MITRE ATT&CK Mapping
| Technique ID | Name | Supporting Evidence |
|---|---|---|
{mitre}

## Recommended SOC Containment Steps
{steps}
"""
    return PlainTextResponse(
        content=md,
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="phylax_case_{case_id}.md"'},
    )


@app.get("/api/v1/health")
async def health():
    online, models = await check_llm_health()
    return {"status": "ok", "llm_online": online, "models": models}


@app.get("/findings", response_class=HTMLResponse)
async def findings_page(request: Request):
    online, models = await check_llm_health()
    cases = list_cases()
    iocs, mitre_findings, yara_hits = [], [], []

    for c in cases:
        for rule in c.get("yara_matches") or []:
            yara_hits.append({
                "rule": rule,
                "case_id": c["id"],
                "artifact": c["artifact_name"],
                "verdict": c.get("verdict"),
            })
        report = c.get("report") or {}
        for ioc in report.get("key_indicators") or []:
            iocs.append({
                "value": ioc,
                "case_id": c["id"],
                "artifact": c["artifact_name"],
                "verdict": c.get("verdict"),
            })
        for m in report.get("mitre_attack") or []:
            mitre_findings.append({
                "technique_id": m.get("technique_id", ""),
                "name": m.get("name", ""),
                "evidence": m.get("evidence", ""),
                "case_id": c["id"],
                "artifact": c["artifact_name"],
            })

    return templates.TemplateResponse(
        request=request,
        name="findings.html",
        context={
            "ollama_online": online,
            "active_model": DEFAULT_MODEL,
            "models": models,
            "iocs": iocs,
            "mitre_findings": mitre_findings,
            "yara_hits": yara_hits,
        },
    )


@app.get("/records", response_class=HTMLResponse)
async def records_page(request: Request):
    online, models = await check_llm_health()
    cases = list_cases()
    return templates.TemplateResponse(
        request=request,
        name="records.html",
        context={
            "ollama_online": online,
            "active_model": DEFAULT_MODEL,
            "models": models,
            "cases": cases,
        },
    )
