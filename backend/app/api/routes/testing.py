"""API routes for the Rule Testing Engine.

Endpoints for:
- Converting rules to Sigma format
- Testing rules against sample events
- Running test suites
- Viewing test results and coverage
"""

import os
from typing import Optional
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from ...db.database import get_db
from ...testing import SigmaConverter, TestRunner
from ...testing.models import ConversionStatus, ResultType
from ...models.rule import RuleCommentCreate

router = APIRouter(prefix="/testing", tags=["Testing"])

# Fixed dataset directory - Security Datasets from OTRF
# In Docker: /app/dataset, locally: backend/../dataset
DATASET_BASE = Path(os.getenv("DATASET_DIR", "/app/dataset"))
if not DATASET_BASE.exists():
    # Fallback for local development
    BACKEND_DIR = Path(__file__).resolve().parent.parent.parent.parent
    DATASET_BASE = BACKEND_DIR.parent / "dataset"
SAMPLE_DATASET_DIR = DATASET_BASE / "sample-events" / "Security-Datasets" / "datasets"


# Request/Response Models

class ConvertRequest(BaseModel):
    """Request to convert a rule to Sigma."""
    rule_id: str = Field(..., description="ID of the rule to convert")


class ConvertResponse(BaseModel):
    """Response with converted Sigma YAML."""
    rule_id: str
    status: str
    sigma_yaml: Optional[str] = None
    error: Optional[str] = None
    source_format: Optional[str] = None
    conversion_time_ms: float = 0


class TestRuleRequest(BaseModel):
    """Request to test a rule from database against events."""
    rule_id: str = Field(..., description="ID of the rule to test")
    events: list[dict] = Field(..., description="List of log events")
    is_malicious: bool = Field(True, description="Whether events are malicious")
    scenario_name: str = Field("Manual Test", description="Name for this test")


class TestRuleDirectRequest(BaseModel):
    """Request to test a rule provided directly as JSON/YAML."""
    rule: dict = Field(..., description="Rule in JSON format (Sigma-like structure)")
    events: list[dict] = Field(..., description="List of log events to test against")
    is_malicious: bool = Field(True, description="Whether events represent malicious activity")


class ConvertRuleDirectRequest(BaseModel):
    """Request to convert a rule provided directly as JSON."""
    rule: dict = Field(..., description="Rule in JSON format to convert to Sigma")


class TestRuleResponse(BaseModel):
    """Response from testing a rule."""
    rule_id: str
    rule_title: str
    scenario_name: str
    triggered: bool
    expected_to_trigger: bool
    result_type: str
    passed: bool
    events_matched: int
    total_events: int
    sigma_yaml: Optional[str] = None
    error: Optional[str] = None
    execution_time_ms: float


class RuleTestResultResponse(BaseModel):
    """Individual test result for a rule against a scenario."""
    rule_id: str
    rule_title: str
    scenario_id: str
    scenario_name: str
    triggered: bool
    expected_to_trigger: bool
    result_type: str
    passed: bool
    events_matched: int
    total_events: int


class RuleTestSummaryResponse(BaseModel):
    """Summary of test results for a single rule."""
    rule_id: str
    rule_title: str
    source_format: str
    conversion_status: str
    scenarios_tested: int
    scenarios_passed: int
    scenarios_failed: int
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    effectiveness: float


class TestSummaryResponse(BaseModel):
    """Summary of test run."""
    test_run_id: str
    started_at: str
    completed_at: Optional[str]
    
    total_rules: int
    rules_tested: int
    rules_skipped: int
    
    total_scenarios: int
    scenarios_passed: int
    scenarios_failed: int
    
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    
    conversions_successful: int
    conversions_passthrough: int
    conversions_failed: int
    
    overall_effectiveness: float
    coverage_percentage: float
    total_execution_time_s: float


class DetailedTestSummaryResponse(BaseModel):
    """Detailed test summary including per-rule breakdown."""
    test_run_id: str
    started_at: str
    completed_at: Optional[str]
    
    total_rules: int
    rules_tested: int
    rules_skipped: int
    
    total_scenarios: int
    scenarios_passed: int
    scenarios_failed: int
    
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    
    conversions_successful: int
    conversions_passthrough: int
    conversions_failed: int
    
    overall_effectiveness: float
    coverage_percentage: float
    total_execution_time_s: float
    
    # Detailed per-rule breakdown
    rule_summaries: list[RuleTestSummaryResponse]


class GenerateSampleEventsRequest(BaseModel):
    """Request to generate sample events for a Sigma rule."""
    sigma_yaml: str = Field(..., description="Sigma rule in YAML format")
    count: int = Field(3, description="Number of sample events to generate (1-10)", ge=1, le=10)
    include_benign: bool = Field(True, description="Include benign events that should NOT trigger")


class GenerateSampleEventsResponse(BaseModel):
    """Response with generated sample events."""
    malicious_events: list[dict] = Field(..., description="Events that SHOULD trigger the rule")
    benign_events: list[dict] = Field(default_factory=list, description="Events that should NOT trigger")
    explanation: str = Field(..., description="Brief explanation of generated events")
    error: Optional[str] = None


# Endpoints

@router.post("/convert", response_model=ConvertResponse)
def convert_rule_to_sigma(
    request: ConvertRequest,
    db: Session = Depends(get_db),
    force_refresh: bool = False,
):
    """
    Convert a rule to Sigma format.
    
    Uses LLM for KQL/EQL rules, passes through for Sigma rules.
    Results are cached to avoid repeated LLM calls.
    """
    from datetime import datetime
    from ...db.repository import RuleRepository
    from ...models.rule import RuleModel, DataSource, MitreMapping
    from ...models.database import SigmaConversion
    
    repository = RuleRepository(db)
    
    # Check cache first (unless force_refresh)
    if not force_refresh:
        cached = db.query(SigmaConversion).filter(
            SigmaConversion.rule_id == request.rule_id
        ).first()
        
        # Return cached result, but skip failed "LLM not configured" errors if LLM is now available
        if cached:
            from ...config import settings
            llm_now_configured = bool(settings.LLM_ENDPOINT and settings.LLM_API_KEY)
            is_llm_not_configured_error = cached.status == "failed" and cached.error and "LLM client not configured" in cached.error
            
            # If LLM is now available but we have a cached "not configured" error, re-convert
            if not (is_llm_not_configured_error and llm_now_configured):
                return ConvertResponse(
                    rule_id=cached.rule_id,
                    status=cached.status,
                    sigma_yaml=cached.sigma_yaml,
                    error=cached.error,
                    source_format=cached.source_format,
                    conversion_time_ms=float(cached.conversion_time_ms),
                )
    
    # Get rule from database
    db_rule = repository.get_rule_by_id(request.rule_id)
    if not db_rule:
        raise HTTPException(status_code=404, detail=f"Rule not found: {request.rule_id}")
    
    # Convert to RuleModel
    rule = RuleModel(
        id=db_rule.id,
        title=db_rule.title,
        description=db_rule.description,
        severity=db_rule.severity,
        source_format=db_rule.source_format,
        source_file=db_rule.source_file,
        raw_content=db_rule.raw_content,
        query=db_rule.query,
        query_language=db_rule.query_language,
        mitre_tactics=db_rule.mitre_tactics or [],
        mitre_techniques=db_rule.mitre_techniques or [],
        mitre_mappings=[
            MitreMapping(
                technique_id=m.technique_id,
                technique_name=m.technique_name,
                tactic=m.tactic,
                subtechnique=bool(m.subtechnique),
            )
            for m in (db_rule.mitre_mappings or [])
        ],
        data_sources=[
            DataSource(
                category=ds.category,
                product=ds.product,
                service=ds.service,
            )
            for ds in (db_rule.data_sources or [])
        ],
        author=db_rule.author,
        references=db_rule.references or [],
        status=db_rule.status,
        tags=db_rule.tags or [],
    )
    
    # Convert using LLM
    converter = SigmaConverter()
    result = converter.convert_with_result(rule)
    
    # Save to cache (upsert)
    existing = db.query(SigmaConversion).filter(
        SigmaConversion.rule_id == request.rule_id
    ).first()
    
    if existing:
        existing.rule_title = db_rule.title
        existing.source_format = result.source_format
        existing.status = result.status.value
        existing.sigma_yaml = result.sigma_yaml
        existing.error = result.error
        existing.conversion_time_ms = str(result.conversion_time_ms)
        existing.converted_at = datetime.utcnow()
    else:
        new_cache = SigmaConversion(
            rule_id=request.rule_id,
            rule_title=db_rule.title,
            source_format=result.source_format,
            status=result.status.value,
            sigma_yaml=result.sigma_yaml,
            error=result.error,
            conversion_time_ms=str(result.conversion_time_ms),
        )
        db.add(new_cache)
    
    db.commit()
    
    return ConvertResponse(
        rule_id=result.rule_id,
        status=result.status.value,
        sigma_yaml=result.sigma_yaml,
        error=result.error,
        source_format=result.source_format,
        conversion_time_ms=result.conversion_time_ms,
    )


@router.get("/convert/{rule_id}", response_model=ConvertResponse)
def get_sigma_for_rule(
    rule_id: str,
    force_refresh: bool = False,
    db: Session = Depends(get_db),
):
    """
    Get Sigma YAML for a specific rule.
    
    Returns cached conversion if available, otherwise converts using LLM.
    Use ?force_refresh=true to bypass cache and re-convert.
    """
    return convert_rule_to_sigma(ConvertRequest(rule_id=rule_id), db, force_refresh)


@router.post("/convert-direct")
def convert_rule_direct(request: ConvertRuleDirectRequest):
    """
    Convert a rule provided directly as JSON to Sigma format.
    
    Accepts a rule in JSON format and returns the Sigma YAML.
    Useful for testing rules before saving them to the database.
    
    Example input:
    ```json
    {
      "rule": {
        "title": "My Detection Rule",
        "description": "Detects suspicious activity",
        "query": "process.name: powershell.exe AND process.args: *-enc*",
        "query_language": "lucene"
      }
    }
    ```
    """
    import yaml
    import time
    
    converter = SigmaConverter()
    rule_data = request.rule
    
    start_time = time.time()
    
    # Check if already Sigma format
    if "detection" in rule_data and "logsource" in rule_data:
        sigma_yaml = yaml.dump(rule_data, default_flow_style=False, sort_keys=False)
        return {
            "status": "passthrough",
            "sigma_yaml": sigma_yaml,
            "message": "Rule is already in Sigma format",
            "conversion_time_ms": (time.time() - start_time) * 1000,
        }
    
    # Build a minimal RuleModel for conversion
    from ...models.rule import RuleModel
    
    rule = RuleModel(
        id=rule_data.get("id", "direct-rule"),
        title=rule_data.get("title", "Untitled Rule"),
        description=rule_data.get("description", ""),
        severity=rule_data.get("severity", rule_data.get("level", "medium")),
        source_format=rule_data.get("source_format", "custom"),
        query=rule_data.get("query", ""),
        query_language=rule_data.get("query_language", "unknown"),
        raw_content=yaml.dump(rule_data) if isinstance(rule_data, dict) else str(rule_data),
    )
    
    result = converter.convert_with_result(rule)
    
    return {
        "status": result.status.value,
        "sigma_yaml": result.sigma_yaml,
        "error": result.error,
        "conversion_time_ms": result.conversion_time_ms,
    }


@router.post("/generate-events", response_model=GenerateSampleEventsResponse)
def generate_sample_events(request: GenerateSampleEventsRequest):
    """
    Generate sample log events for a Sigma rule using LLM.
    
    Takes a Sigma rule YAML and generates realistic sample events
    that would trigger the rule (malicious) and optionally events
    that should NOT trigger (benign).
    """
    import json
    import yaml
    import google.generativeai as genai
    from ...config import settings
    
    # Check LLM configuration
    if not settings.LLM_API_KEY:
        return GenerateSampleEventsResponse(
            malicious_events=[],
            benign_events=[],
            explanation="",
            error="LLM API key not configured. Set LLM_API_KEY.",
        )
    
    # Parse the Sigma rule
    try:
        rule = yaml.safe_load(request.sigma_yaml)
        if not rule or not isinstance(rule, dict):
            raise ValueError("Invalid YAML")
    except Exception as e:
        return GenerateSampleEventsResponse(
            malicious_events=[],
            benign_events=[],
            explanation="",
            error=f"Failed to parse Sigma YAML: {e}",
        )
    
    # Initialize LLM client
    genai.configure(api_key=settings.LLM_API_KEY)

    # Cap count so output stays well within token budget
    event_count = min(request.count, 3)
    benign_instruction = (
        f"Also generate {event_count} benign_events that should NOT trigger the rule."
        if request.include_benign
        else 'Set benign_events to [].'
    )

    system_prompt = """You are a security detection engineer. Generate compact sample log events for testing Sigma rules.

Return ONLY a JSON object — no markdown, no explanation outside the JSON:
{
  "malicious_events": [{"field": "value"}, ...],
  "benign_events": [{"field": "value"}, ...],
  "explanation": "one sentence"
}

Rules:
- malicious_events MUST match the Sigma rule's detection logic exactly
- benign_events must NOT match (use legitimate values)
- Keep each event to the minimum fields needed: the detection fields + EventID/CommandLine/Image as applicable
- Use realistic values (real paths, real command names)
- Output valid JSON only"""

    user_prompt = (
        f"Generate {event_count} malicious_events for this Sigma rule. {benign_instruction}\n\n"
        f"Sigma rule:\n```yaml\n{request.sigma_yaml}\n```"
    )

    def _call_llm(prompt: str) -> dict:
        model = genai.GenerativeModel(
            model_name=settings.LLM_MODEL,
            system_instruction=system_prompt,
        )
        response = model.generate_content(
            prompt,
            generation_config=genai.types.GenerationConfig(
                temperature=0.4,
                max_output_tokens=8192,
                response_mime_type="application/json",
            ),
        )
        content = response.text.strip()
        # Strip markdown fences if the model ignores response_mime_type
        if content.startswith("```"):
            content = content.split("```", 2)[-1] if content.count("```") >= 2 else content
            content = content.lstrip("json").strip()
            if content.endswith("```"):
                content = content[:-3].strip()
        return json.loads(content)

    try:
        result = _call_llm(user_prompt)
        return GenerateSampleEventsResponse(
            malicious_events=result.get("malicious_events", []),
            benign_events=result.get("benign_events", []),
            explanation=result.get("explanation", "Generated sample events for testing."),
        )
    except json.JSONDecodeError:
        # Retry with a simpler, shorter prompt asking for 1 event only
        try:
            simple_prompt = (
                f"Generate 1 malicious log event JSON object that triggers this Sigma rule. "
                f"Return only: {{\"malicious_events\":[{{...}}],\"benign_events\":[],\"explanation\":\"...\"}}\n\n"
                f"Rule detection:\n{request.sigma_yaml[:800]}"
            )
            result = _call_llm(simple_prompt)
            return GenerateSampleEventsResponse(
                malicious_events=result.get("malicious_events", []),
                benign_events=result.get("benign_events", []),
                explanation=result.get("explanation", "Generated (fallback) sample events."),
            )
        except Exception as retry_err:
            return GenerateSampleEventsResponse(
                malicious_events=[],
                benign_events=[],
                explanation="",
                error=f"LLM generation failed after retry: {retry_err}",
            )
    except Exception as e:
        return GenerateSampleEventsResponse(
            malicious_events=[],
            benign_events=[],
            explanation="",
            error=f"LLM request failed: {e}",
        )


@router.post("/test-direct")
def test_rule_direct(request: TestRuleDirectRequest):
    """
    Test a rule provided directly as JSON against sample events.
    
    No database required - provide the rule and events directly.
    
    Example input:
    ```json
    {
      "rule": {
        "title": "Detect Mimikatz",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
          "selection": {"Image|endswith": "mimikatz.exe"},
          "condition": "selection"
        }
      },
      "events": [
        {"Image": "C:\\\\temp\\\\mimikatz.exe", "CommandLine": "sekurlsa::logonpasswords"}
      ],
      "is_malicious": true
    }
    ```
    """
    import time
    import yaml
    
    from ...testing.executor import SigmaExecutor
    
    start_time = time.time()
    rule_data = request.rule
    events = request.events
    
    # Convert to Sigma YAML if needed
    if "detection" in rule_data and "logsource" in rule_data:
        sigma_yaml = yaml.dump(rule_data, default_flow_style=False, sort_keys=False)
    else:
        # Try to convert using LLM
        converter = SigmaConverter()
        from ...models.rule import RuleModel
        
        rule = RuleModel(
            id=rule_data.get("id", "test-rule"),
            title=rule_data.get("title", "Test Rule"),
            description=rule_data.get("description", ""),
            severity=rule_data.get("severity", "medium"),
            source_format="custom",
            query=rule_data.get("query", ""),
            query_language=rule_data.get("query_language", "unknown"),
            raw_content=yaml.dump(rule_data),
        )
        result = converter.convert_with_result(rule)
        
        if result.status.value == "failed":
            return {
                "error": f"Failed to convert rule to Sigma: {result.error}",
                "triggered": False,
                "passed": False,
            }
        sigma_yaml = result.sigma_yaml
    
    # Execute the rule against all events at once
    executor = SigmaExecutor()
    match_result = executor.execute(sigma_yaml, events)
    
    triggered = match_result.triggered
    matched_events = match_result.matched_events
    expected = request.is_malicious
    
    # Determine result type and explanation
    rule_title = rule_data.get("title", "Test Rule")
    events_info = f"{len(matched_events)} of {len(events)} events matched"
    
    if triggered and expected:
        result_type = "true_positive"
        passed = True
        result_explanation = (
            f"✅ **Correct Detection**: The rule '{rule_title}' correctly triggered on malicious events. "
            f"{events_info}. This indicates the rule is properly detecting the intended threat behavior."
        )
    elif not triggered and not expected:
        result_type = "true_negative"
        passed = True
        result_explanation = (
            f"✅ **Correct Non-Detection**: The rule '{rule_title}' correctly did NOT trigger on benign events. "
            f"No events matched. This confirms the rule is not over-matching on legitimate activity."
        )
    elif triggered and not expected:
        result_type = "false_positive"
        passed = False
        result_explanation = (
            f"⚠️ **False Positive**: The rule '{rule_title}' incorrectly triggered on benign events. "
            f"{events_info}. This means the rule is too broad and may generate noise in production. "
            f"Consider adding filters or exclusions to reduce false positives."
        )
    else:
        result_type = "false_negative"
        passed = False
        result_explanation = (
            f"❌ **False Negative**: The rule '{rule_title}' failed to trigger on malicious events. "
            f"No events matched when they should have. This indicates the detection logic may be too narrow "
            f"or the event field names don't match what the rule expects. Review the detection conditions."
        )
    
    return {
        "rule_title": rule_title,
        "triggered": triggered,
        "expected_to_trigger": expected,
        "result_type": result_type,
        "result_explanation": result_explanation,
        "passed": passed,
        "events_matched": len(matched_events),
        "total_events": len(events),
        "sigma_yaml": sigma_yaml,
        "execution_time_ms": (time.time() - start_time) * 1000,
    }


@router.post("/run", response_model=TestRuleResponse)
def test_rule(
    request: TestRuleRequest,
    db: Session = Depends(get_db),
):
    """
    Test a rule from the database against a set of events.
    
    Returns whether the rule triggered and if the result was correct.
    """
    runner = TestRunner(db)
    
    result = runner.test_rule(
        rule_id=request.rule_id,
        events=request.events,
        scenario_name=request.scenario_name,
        is_malicious=request.is_malicious,
    )
    
    return TestRuleResponse(
        rule_id=result.rule_id,
        rule_title=result.rule_title,
        scenario_name=result.scenario_name,
        triggered=result.triggered,
        expected_to_trigger=result.expected_to_trigger,
        result_type=result.result_type.value,
        passed=result.passed,
        events_matched=result.events_matched,
        total_events=result.total_events,
        sigma_yaml=result.sigma_yaml,
        error=result.error,
        execution_time_ms=result.execution_time_ms,
    )


@router.post("/run-single")
def test_single_rule_against_dataset(
    rule_id: str,
    dataset_path: str,
    db: Session = Depends(get_db),
):
    """
    Test ONE rule against ONE dataset file.
    
    This is a simple test - no batch processing.
    
    Args:
        rule_id: ID of the rule to test
        dataset_path: Relative path to the dataset JSON file (from /datasets endpoint)
    
    Example:
        POST /testing/run-single?rule_id=abc123&dataset_path=atomic/windows/defense_evasion/host/sample.json
    """
    import json
    import time
    
    start_time = time.time()
    
    # Load dataset
    dataset_file = SAMPLE_DATASET_DIR / dataset_path
    if not dataset_file.exists():
        raise HTTPException(status_code=404, detail=f"Dataset not found: {dataset_path}")
    
    # Skip macOS metadata files
    if '__MACOSX' in str(dataset_file) or dataset_file.name.startswith('._'):
        raise HTTPException(status_code=400, detail="Invalid dataset file (macOS metadata)")
    
    # Load events from dataset
    try:
        content = None
        for encoding in ['utf-8', 'latin-1', 'cp1252']:
            try:
                with open(dataset_file, 'r', encoding=encoding) as f:
                    content = f.read().strip()
                break
            except UnicodeDecodeError:
                continue
        
        if content is None:
            raise HTTPException(status_code=400, detail="Could not decode dataset file")
        
        # Parse JSON or NDJSON
        try:
            data = json.loads(content)
            events = [data] if isinstance(data, dict) else data
        except json.JSONDecodeError:
            # Try NDJSON
            events = []
            for line in content.split('\n'):
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        
        if not events:
            raise HTTPException(status_code=400, detail="No events found in dataset")
            
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Failed to load dataset: {str(e)}")
    
    # Test the rule
    runner = TestRunner(db)
    result = runner.test_rule(
        rule_id=rule_id,
        events=events,
        scenario_name=dataset_file.stem,
        is_malicious=True,
    )
    
    return {
        "rule_id": result.rule_id,
        "rule_title": result.rule_title,
        "dataset": dataset_path,
        "dataset_name": dataset_file.stem,
        "triggered": result.triggered,
        "expected_to_trigger": result.expected_to_trigger,
        "result_type": result.result_type.value,
        "passed": result.passed,
        "events_matched": result.events_matched,
        "total_events": result.total_events,
        "sigma_yaml": result.sigma_yaml,
        "error": result.error,
        "execution_time_ms": (time.time() - start_time) * 1000,
    }


@router.post("/run-all", response_model=TestSummaryResponse)
def run_all_tests(
    source_format: Optional[str] = None,
    max_rules: int = 50,
    max_scenarios: Optional[int] = None,
    parallel: bool = True,
    workers: int = 4,
    db: Session = Depends(get_db),
):
    """
    Run all rules against the Security Datasets sample data.
    
    Uses the fixed dataset directory: dataset/sample-events/Security-Datasets/datasets
    Returns comprehensive test summary with TP/FP/TN/FN metrics.
    
    Query params:
    - source_format: Filter by rule format (sigma, sentinel, elastic). Use 'sigma' to skip LLM.
    - max_rules: Limit number of rules to test (for quick runs)
    - max_scenarios: Limit number of scenarios to test against
    - parallel: Enable parallel scenario execution (default: true)
    - workers: Number of parallel workers (default: 4)
    """
    runner = TestRunner(db)
    
    summary = runner.run_all_tests(
        str(SAMPLE_DATASET_DIR),
        source_format_filter=source_format,
        max_rules=max_rules,
        max_scenarios=max_scenarios,
        parallel=parallel,
        workers=workers,
    )
    
    return TestSummaryResponse(
        test_run_id=summary.test_run_id,
        started_at=summary.started_at.isoformat(),
        completed_at=summary.completed_at.isoformat() if summary.completed_at else None,
        total_rules=summary.total_rules,
        rules_tested=summary.rules_tested,
        rules_skipped=summary.rules_skipped,
        total_scenarios=summary.total_scenarios,
        scenarios_passed=summary.scenarios_passed,
        scenarios_failed=summary.scenarios_failed,
        true_positives=summary.true_positives,
        false_positives=summary.false_positives,
        true_negatives=summary.true_negatives,
        false_negatives=summary.false_negatives,
        conversions_successful=summary.conversions_successful,
        conversions_passthrough=summary.conversions_passthrough,
        conversions_failed=summary.conversions_failed,
        overall_effectiveness=summary.overall_effectiveness,
        coverage_percentage=summary.coverage_percentage,
        total_execution_time_s=summary.total_execution_time_s,
    )


@router.post("/run-all-detailed", response_model=DetailedTestSummaryResponse)
def run_all_tests_detailed(
    source_format: Optional[str] = None,
    max_rules: int = 50,
    max_scenarios: Optional[int] = None,
    parallel: bool = True,
    workers: int = 4,
    db: Session = Depends(get_db),
):
    """
    Run all rules against the Security Datasets sample data with detailed per-rule breakdown.
    
    Query params:
    - source_format: Filter by rule format (sigma, sentinel, elastic). Use 'sigma' to skip LLM.
    - max_rules: Limit number of rules to test (for quick runs)
    - max_scenarios: Limit number of scenarios to test against
    - parallel: Enable parallel scenario execution (default: true)
    - workers: Number of parallel workers (default: 4)
    
    Returns comprehensive test summary including individual rule performance metrics.
    Use this for detailed analysis of rule effectiveness.
    """
    runner = TestRunner(db)
    
    summary = runner.run_all_tests(
        str(SAMPLE_DATASET_DIR),
        source_format_filter=source_format,
        max_rules=max_rules,
        max_scenarios=max_scenarios,
        parallel=parallel,
        workers=workers,
    )
    
    # Convert rule summaries to response format
    rule_summaries = [
        RuleTestSummaryResponse(
            rule_id=rs.rule_id,
            rule_title=rs.rule_title,
            source_format=rs.source_format,
            conversion_status=rs.conversion_status.value,
            scenarios_tested=rs.scenarios_tested,
            scenarios_passed=rs.scenarios_passed,
            scenarios_failed=rs.scenarios_failed,
            true_positives=rs.true_positives,
            false_positives=rs.false_positives,
            true_negatives=rs.true_negatives,
            false_negatives=rs.false_negatives,
            effectiveness=rs.effectiveness,
        )
        for rs in summary.rule_summaries
    ]
    
    return DetailedTestSummaryResponse(
        test_run_id=summary.test_run_id,
        started_at=summary.started_at.isoformat(),
        completed_at=summary.completed_at.isoformat() if summary.completed_at else None,
        total_rules=summary.total_rules,
        rules_tested=summary.rules_tested,
        rules_skipped=summary.rules_skipped,
        total_scenarios=summary.total_scenarios,
        scenarios_passed=summary.scenarios_passed,
        scenarios_failed=summary.scenarios_failed,
        true_positives=summary.true_positives,
        false_positives=summary.false_positives,
        true_negatives=summary.true_negatives,
        false_negatives=summary.false_negatives,
        conversions_successful=summary.conversions_successful,
        conversions_passthrough=summary.conversions_passthrough,
        conversions_failed=summary.conversions_failed,
        overall_effectiveness=summary.overall_effectiveness,
        coverage_percentage=summary.coverage_percentage,
        total_execution_time_s=summary.total_execution_time_s,
        rule_summaries=rule_summaries,
    )


@router.get("/coverage")
def get_test_coverage(
    db: Session = Depends(get_db),
):
    """
    Get test coverage information.
    
    Shows conversion stats and dataset availability (JSON files only).
    Uses fixed dataset: dataset/sample-events/Security-Datasets/datasets
    """
    from ...db.repository import RuleRepository
    
    repository = RuleRepository(db)
    
    # Get all rules
    rules = repository.get_rules(limit=10000)
    
    # Check conversion capability
    converter = SigmaConverter()
    conversion_stats = {
        "sigma": 0,
        "sentinel": 0,
        "elastic": 0,
    }
    
    for rule in rules:
        fmt = rule.source_format or "unknown"
        if fmt in conversion_stats:
            conversion_stats[fmt] += 1
        else:
            conversion_stats[fmt] = 1
    
    # Check dataset availability - JSON files only
    dataset_info = {
        "path": str(SAMPLE_DATASET_DIR),
        "exists": SAMPLE_DATASET_DIR.exists(),
        "atomic_json_files": 0,
        "compound_json_files": 0,
    }
    
    if SAMPLE_DATASET_DIR.exists():
        atomic_path = SAMPLE_DATASET_DIR / "atomic"
        compound_path = SAMPLE_DATASET_DIR / "compound"
        if atomic_path.exists():
            dataset_info["atomic_json_files"] = sum(1 for _ in atomic_path.rglob("*.json"))
        if compound_path.exists():
            dataset_info["compound_json_files"] = sum(1 for _ in compound_path.rglob("*.json"))
    
    return {
        "total_rules": len(rules),
        "format_distribution": conversion_stats,
        "llm_configured": converter._client is not None,
        "dataset": dataset_info,
    }


@router.get("/datasets")
def list_datasets(
    platform: Optional[str] = None,
    tactic: Optional[str] = None,
    limit: int = 100,
):
    """
    List available JSON datasets from Security Datasets.
    
    Scans for .json files in atomic/compound directories.
    
    Query params:
    - platform: Filter by platform (windows, linux, aws)
    - tactic: Filter by MITRE tactic (credential_access, defense_evasion, etc.)
    - limit: Max datasets to return (default 100)
    """
    if not SAMPLE_DATASET_DIR.exists():
        return {
            "error": f"Dataset path not found: {SAMPLE_DATASET_DIR}",
            "count": 0,
            "datasets": [],
        }
    
    datasets = []
    
    # Scan atomic and compound directories
    for dataset_type in ["atomic", "compound"]:
        type_path = SAMPLE_DATASET_DIR / dataset_type
        if not type_path.exists():
            continue
        
        # Scan platform directories (windows, linux, aws)
        for platform_dir in type_path.iterdir():
            if not platform_dir.is_dir() or platform_dir.name.startswith("_"):
                continue
            
            # Filter by platform if specified
            if platform and platform_dir.name.lower() != platform.lower():
                continue
            
            # Scan tactic directories (credential_access, defense_evasion, etc.)
            for tactic_dir in platform_dir.iterdir():
                if not tactic_dir.is_dir():
                    continue
                
                # Filter by tactic if specified
                if tactic and tactic_dir.name.lower() != tactic.lower():
                    continue
                
                # Scan host/network subdirectories
                for sub_dir in tactic_dir.iterdir():
                    if not sub_dir.is_dir():
                        continue
                    
                    # Find only JSON files
                    for json_file in sub_dir.glob("*.json"):
                        datasets.append({
                            "id": json_file.stem,
                            "path": str(json_file.relative_to(SAMPLE_DATASET_DIR)),
                            "type": dataset_type,
                            "platform": platform_dir.name,
                            "tactic": tactic_dir.name,
                            "data_type": sub_dir.name,
                            "format": "json",
                            "size_bytes": json_file.stat().st_size,
                        })
                        
                        if len(datasets) >= limit:
                            break
                    if len(datasets) >= limit:
                        break
                if len(datasets) >= limit:
                    break
            if len(datasets) >= limit:
                break
        if len(datasets) >= limit:
            break
    
    # Sort by platform, tactic, id
    datasets.sort(key=lambda d: (d["platform"], d["tactic"], d["id"]))
    
    return {
        "count": len(datasets),
        "dataset_path": str(SAMPLE_DATASET_DIR),
        "platforms": list(set(d["platform"] for d in datasets)),
        "tactics": list(set(d["tactic"] for d in datasets)),
        "datasets": datasets[:limit],
    }


@router.get("/datasets/{dataset_id}/events")
def get_dataset_events(
    dataset_id: str,
    limit: int = 100,
):
    """
    Load events from a specific JSON dataset.
    
    Parses JSON files and returns structured events.
    """
    import json
    
    # Find the dataset JSON file
    json_files = list(SAMPLE_DATASET_DIR.rglob(f"*{dataset_id}*.json"))
    
    if not json_files:
        raise HTTPException(status_code=404, detail=f"Dataset not found: {dataset_id}")
    
    events = []
    file_path = json_files[0]
    
    try:
        with open(file_path, 'r') as f:
            content = f.read()
        
        # JSON format - could be array or newline-delimited
        try:
            data = json.loads(content)
            if isinstance(data, list):
                events = data[:limit]
            else:
                events = [data]
        except json.JSONDecodeError:
            # Try newline-delimited JSON
            for line in content.strip().split("\n")[:limit]:
                if line.strip():
                    try:
                        events.append(json.loads(line))
                    except:
                        pass
        
        return {
            "dataset_id": dataset_id,
            "file_path": str(file_path.relative_to(SAMPLE_DATASET_DIR)),
            "event_count": len(events),
            "events": events,
        }
    
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Error reading dataset: {str(e)}")


@router.post("/batch-convert")
def batch_convert_rules(
    rule_ids: Optional[list[str]] = None,
    db: Session = Depends(get_db),
):
    """
    Convert multiple rules to Sigma format.
    
    If rule_ids not provided, converts all non-Sigma rules.
    """
    from ...db.repository import RuleRepository
    from ...models.rule import RuleModel, DataSource, MitreMapping
    
    repository = RuleRepository(db)
    converter = SigmaConverter()
    
    # Get rules
    if rule_ids:
        db_rules = [repository.get_rule_by_id(rid) for rid in rule_ids]
        db_rules = [r for r in db_rules if r is not None]
    else:
        # Get all non-Sigma rules
        db_rules = [
            r for r in repository.get_rules(limit=10000)
            if r.source_format != "sigma"
        ]
    
    results = []
    for db_rule in db_rules:
        rule = RuleModel(
            id=db_rule.id,
            title=db_rule.title,
            description=db_rule.description,
            severity=db_rule.severity,
            source_format=db_rule.source_format,
            raw_content=db_rule.raw_content,
            query=db_rule.query,
            query_language=db_rule.query_language,
            mitre_tactics=db_rule.mitre_tactics or [],
            mitre_techniques=db_rule.mitre_techniques or [],
            data_sources=[
                DataSource(
                    category=ds.category,
                    product=ds.product,
                    service=ds.service,
                )
                for ds in (db_rule.data_sources or [])
            ],
        )
        
        result = converter.convert_with_result(rule)
        results.append({
            "rule_id": result.rule_id,
            "status": result.status.value,
            "source_format": result.source_format,
            "conversion_time_ms": result.conversion_time_ms,
            "error": result.error,
        })
    
    # Summary
    success = sum(1 for r in results if r["status"] == "success")
    passthrough = sum(1 for r in results if r["status"] == "passthrough")
    failed = sum(1 for r in results if r["status"] == "failed")
    
    return {
        "total": len(results),
        "successful": success,
        "passthrough": passthrough,
        "failed": failed,
        "results": results,
    }


# Rule Comments Endpoints

@router.post("/comments", response_model=dict)
def add_rule_comment(
    comment: RuleCommentCreate,
    db: Session = Depends(get_db),
):
    """
    Add a comment/feedback to a rule from SOC engineers.
    
    Use this to document observations, false positives, tuning notes, etc.
    """
    from ...models.database import RuleComment, Rule
    
    # Verify rule exists
    rule = db.query(Rule).filter(Rule.id == comment.rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule not found: {comment.rule_id}")
    
    # Create comment
    db_comment = RuleComment(
        rule_id=comment.rule_id,
        author=comment.author,
        comment_type=comment.comment_type.value,
        comment_text=comment.comment_text,
    )
    
    db.add(db_comment)
    db.commit()
    db.refresh(db_comment)
    
    return {
        "id": db_comment.id,
        "rule_id": db_comment.rule_id,
        "author": db_comment.author,
        "comment_type": db_comment.comment_type,
        "comment_text": db_comment.comment_text,
        "created_at": db_comment.created_at.isoformat(),
    }


@router.get("/comments/{rule_id}")
def get_rule_comments(
    rule_id: str,
    db: Session = Depends(get_db),
):
    """
    Get all comments for a specific rule.
    
    Returns comments sorted by creation date (newest first).
    """
    from ...models.database import RuleComment
    
    comments = db.query(RuleComment)\
        .filter(RuleComment.rule_id == rule_id)\
        .order_by(RuleComment.created_at.desc())\
        .all()
    
    return {
        "rule_id": rule_id,
        "count": len(comments),
        "comments": [
            {
                "id": c.id,
                "author": c.author,
                "comment_type": c.comment_type,
                "comment_text": c.comment_text,
                "created_at": c.created_at.isoformat(),
            }
            for c in comments
        ],
    }


@router.delete("/comments/{comment_id}")
def delete_rule_comment(
    comment_id: int,
    db: Session = Depends(get_db),
):
    """
    Delete a rule comment by ID.
    """
    from ...models.database import RuleComment
    
    comment = db.query(RuleComment).filter(RuleComment.id == comment_id).first()
    if not comment:
        raise HTTPException(status_code=404, detail="Comment not found")
    
    db.delete(comment)
    db.commit()
    
    return {"message": "Comment deleted successfully", "id": comment_id}
