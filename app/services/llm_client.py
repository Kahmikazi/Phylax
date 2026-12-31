import json
import httpx

from app.config import DEFAULT_MODEL, LLM_API_KEY, LLM_BASE_URL
from app.schemas import TriageReport


def _headers() -> dict[str, str]:
    headers = {"Content-Type": "application/json"}
    if LLM_API_KEY:
        headers["Authorization"] = f"Bearer {LLM_API_KEY}"
    return headers


async def check_llm_health() -> tuple[bool, list[str]]:
    """Ping /models on any OpenAI-compatible server and return available model IDs."""
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{LLM_BASE_URL}/models", headers=_headers())
            resp.raise_for_status()
            data = resp.json()
            models = [m["id"] for m in data.get("data", []) if "id" in m]
            return True, models
    except Exception:
        return False, []


async def run_triage(
    system_prompt: str,
    telemetry_text: str,
    model: str | None = None,
) -> TriageReport:
    """Send sanitized telemetry to any OpenAI-compatible endpoint and return a TriageReport."""
    target_model = model or DEFAULT_MODEL
    schema_json = json.dumps(TriageReport.model_json_schema(), indent=2)

    full_system_prompt = (
        f"{system_prompt}\n\n"
        "You MUST respond with valid JSON matching this exact schema (no markdown fences):\n"
        f"{schema_json}"
    )

    payload = {
        "model": target_model,
        "temperature": 0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": full_system_prompt},
            {
                "role": "user",
                "content": f"Analyze the following defensive telemetry:\n\n{telemetry_text}",
            },
        ],
    }

    async with httpx.AsyncClient(timeout=180.0) as client:
        resp = await client.post(
            f"{LLM_BASE_URL}/chat/completions",
            headers=_headers(),
            json=payload,
        )
        resp.raise_for_status()
        content = resp.json()["choices"][0]["message"]["content"]
        return TriageReport.model_validate(json.loads(content))
