from typing import Any, Literal
from pydantic import BaseModel, Field


class MitreTechnique(BaseModel):
    technique_id: str = Field(..., description="MITRE ATT&CK ID, e.g., T1059.001")
    name: str = Field(..., description="Technique name")
    evidence: str = Field(..., description="Supporting evidence from the telemetry")


class TriageReport(BaseModel):
    verdict: Literal["Benign", "Suspicious", "Malicious"]
    risk_score: int = Field(..., ge=0, le=100)
    executive_summary: str
    key_indicators: list[str] = Field(default_factory=list)
    mitre_attack: list[MitreTechnique] = Field(default_factory=list)
    containment_steps: list[str] = Field(default_factory=list)


class TelemetryInput(BaseModel):
    filename: str
    hashes: dict[str, Any] = Field(default_factory=dict)
    file_entropy: float = 0.0
    yara_matches: list[str] = Field(default_factory=list)
    pe_info: dict[str, Any] = Field(default_factory=dict)
    strings_sample: list[str] = Field(default_factory=list)
