"""Data models for the Rule Testing Engine."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class ResultType(str, Enum):
    """Test result classification."""
    TRUE_POSITIVE = "true_positive"    # Rule triggered correctly on malicious
    FALSE_POSITIVE = "false_positive"  # Rule triggered incorrectly on benign
    TRUE_NEGATIVE = "true_negative"    # Rule correctly didn't trigger on benign
    FALSE_NEGATIVE = "false_negative"  # Rule failed to trigger on malicious


class ConversionStatus(str, Enum):
    """Status of rule conversion to Sigma."""
    SUCCESS = "success"
    PASSTHROUGH = "passthrough"  # Already Sigma, used raw_content
    FAILED = "failed"
    PENDING = "pending"


@dataclass
class TestScenario:
    """A test scenario with events and expected outcomes."""
    
    id: str
    name: str
    description: str
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    is_malicious: bool = True  # True = attack scenario, False = benign
    events: list[dict] = field(default_factory=list)
    expected_rule_ids: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    
    @classmethod
    def from_dict(cls, data: dict) -> "TestScenario":
        """Create TestScenario from dictionary."""
        scenario_data = data.get("scenario", data)
        return cls(
            id=scenario_data.get("id", "unknown"),
            name=scenario_data.get("name", "Unnamed Scenario"),
            description=scenario_data.get("description", ""),
            mitre_technique=scenario_data.get("mitre_technique"),
            mitre_tactic=scenario_data.get("mitre_tactic"),
            is_malicious=scenario_data.get("is_malicious", True),
            events=data.get("events", []),
            expected_rule_ids=scenario_data.get("expected_rule_ids", []),
            tags=scenario_data.get("tags", []),
        )


@dataclass
class ConversionResult:
    """Result of converting a rule to Sigma format."""
    
    rule_id: str
    status: ConversionStatus
    sigma_yaml: Optional[str] = None
    error: Optional[str] = None
    source_format: Optional[str] = None
    conversion_time_ms: float = 0.0


@dataclass
class TestResult:
    """Result of testing a single rule against a scenario."""
    
    rule_id: str
    rule_title: str
    scenario_id: str
    scenario_name: str
    
    # Execution results
    triggered: bool
    expected_to_trigger: bool
    result_type: ResultType
    
    # Details
    events_matched: int = 0
    total_events: int = 0
    matched_events: list[dict] = field(default_factory=list)
    
    # Sigma conversion info
    sigma_yaml: Optional[str] = None
    conversion_status: ConversionStatus = ConversionStatus.SUCCESS
    
    # Timing
    execution_time_ms: float = 0.0
    
    # Errors
    error: Optional[str] = None
    
    @property
    def passed(self) -> bool:
        """Test passed if result matches expectation."""
        return self.result_type in (ResultType.TRUE_POSITIVE, ResultType.TRUE_NEGATIVE)


@dataclass
class RuleTestSummary:
    """Summary of all test results for a single rule."""
    
    rule_id: str
    rule_title: str
    source_format: str
    
    # Conversion
    sigma_yaml: Optional[str] = None
    conversion_status: ConversionStatus = ConversionStatus.PENDING
    
    # Test counts
    scenarios_tested: int = 0
    scenarios_passed: int = 0
    scenarios_failed: int = 0
    
    # Result breakdown
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0
    
    # Individual results
    results: list[TestResult] = field(default_factory=list)
    
    @property
    def effectiveness(self) -> float:
        """Calculate rule effectiveness percentage."""
        total = self.scenarios_tested
        if total == 0:
            return 0.0
        return (self.scenarios_passed / total) * 100


@dataclass
class TestSummary:
    """Overall test run summary."""
    
    test_run_id: str
    started_at: datetime
    completed_at: Optional[datetime] = None
    
    # Counts
    total_rules: int = 0
    rules_tested: int = 0
    rules_skipped: int = 0  # Failed conversion
    
    total_scenarios: int = 0
    scenarios_passed: int = 0
    scenarios_failed: int = 0
    
    # Result breakdown
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0
    
    # Conversion stats
    conversions_successful: int = 0
    conversions_passthrough: int = 0  # Already Sigma
    conversions_failed: int = 0
    
    # Timing
    total_execution_time_s: float = 0.0
    
    # Detailed results
    rule_summaries: list[RuleTestSummary] = field(default_factory=list)
    
    @property
    def overall_effectiveness(self) -> float:
        """Overall effectiveness percentage."""
        total = self.scenarios_passed + self.scenarios_failed
        if total == 0:
            return 0.0
        return (self.scenarios_passed / total) * 100
    
    @property
    def coverage_percentage(self) -> float:
        """Percentage of rules that were testable."""
        if self.total_rules == 0:
            return 0.0
        return (self.rules_tested / self.total_rules) * 100
