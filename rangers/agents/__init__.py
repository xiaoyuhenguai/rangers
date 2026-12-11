from __future__ import annotations

from rangers.agents.auth import run_auth
from rangers.agents.base import Executor, LlmRunner, Outcome, RunContext
from rangers.agents.business import run_business
from rangers.agents.completeness import run_completeness
from rangers.agents.correlation import run_correlation
from rangers.agents.file import run_file
from rangers.agents.freeattack import run_freeattack
from rangers.agents.injection import run_injection
from rangers.agents.planner import run_planner
from rangers.agents.poc import run_poc
from rangers.agents.recon import run_recon
from rangers.agents.report import run_report
from rangers.agents.surface import run_cve, run_surface
from rangers.agents.verification import run_verification

ROLE_EXECUTORS: dict[str, Executor] = {
    "surface-agent": run_surface,
    "recon-agent": run_recon,
    "planner-agent": run_planner,
    "injection-agent": run_injection,
    "auth-agent": run_auth,
    "file-agent": run_file,
    "business-agent": run_business,
    "poc-agent": run_poc,
    "completeness-agent": run_completeness,
    "verification-agent": run_verification,
    "correlation-agent": run_correlation,
    "free-attack-agent": run_freeattack,
    "report-agent": run_report,
}

CAPABILITY_EXECUTORS: dict[str, Executor] = {
    "surface": run_surface, "cve": run_cve, "recon": run_recon,
    "plan": run_planner, "injection": run_injection, "auth": run_auth,
    "file": run_file, "business": run_business, "poc": run_poc,
    "completeness": run_completeness, "verification": run_verification,
    "correlation": run_correlation, "freeattack": run_freeattack, "report": run_report,
}

__all__ = ["Executor", "LlmRunner", "Outcome", "RunContext", "ROLE_EXECUTORS",
           "run_surface", "run_cve", "run_recon", "run_planner", "run_injection",
           "run_auth", "run_file", "run_business", "run_poc", "run_completeness",
           "run_verification", "run_correlation", "run_freeattack", "run_report"]
