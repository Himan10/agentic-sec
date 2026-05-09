"""Test Runner - Orchestrate rule testing against sample datasets.

This module provides the main testing orchestration:
1. Load rules from database
2. Convert to Sigma format (using LLM if needed)
3. Load test scenarios
4. Execute rules against scenarios
5. Generate test results and reports
"""

import json
import logging
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import Optional

from sqlalchemy.orm import Session

from ..db.repository import RuleRepository
from ..models.database import SigmaConversion
from ..models.rule import RuleModel
from .models import (
    ConversionStatus,
    ResultType,
    RuleTestSummary,
    TestResult,
    TestScenario,
    TestSummary,
)
from .sigma_converter import SigmaConverter
from .executor import SigmaExecutor

logger = logging.getLogger(__name__)


class TestRunner:
    """Orchestrates rule testing against sample datasets."""
    
    def __init__(self, db: Session):
        """
        Initialize the test runner.
        
        Args:
            db: SQLAlchemy database session
        """
        self.db = db
        self.repository = RuleRepository(db)
        self.converter = SigmaConverter()
        self.executor = SigmaExecutor()
    
    def test_rule(
        self,
        rule_id: str,
        events: list[dict],
        scenario_id: str = "manual",
        scenario_name: str = "Manual Test",
        is_malicious: bool = True,
        expected_to_trigger: Optional[bool] = None,
    ) -> TestResult:
        """
        Test a single rule against a set of events.
        
        Args:
            rule_id: ID of the rule to test
            events: List of log events to test against
            scenario_id: Identifier for the test scenario
            scenario_name: Human-readable scenario name
            is_malicious: Whether events represent malicious activity
            expected_to_trigger: Override for expected behavior
            
        Returns:
            TestResult with execution details
        """
        start_time = time.time()
        
        # Get rule from database
        db_rule = self.repository.get_rule_by_id(rule_id)
        if not db_rule:
            return TestResult(
                rule_id=rule_id,
                rule_title="Unknown",
                scenario_id=scenario_id,
                scenario_name=scenario_name,
                triggered=False,
                expected_to_trigger=is_malicious,
                result_type=ResultType.FALSE_NEGATIVE,
                error=f"Rule not found: {rule_id}",
            )
        
        # Convert database model to RuleModel
        rule = self._db_to_model(db_rule)
        
        # Convert to Sigma
        conversion = self.converter.convert_with_result(rule)
        
        if conversion.status == ConversionStatus.FAILED:
            return TestResult(
                rule_id=rule_id,
                rule_title=rule.title,
                scenario_id=scenario_id,
                scenario_name=scenario_name,
                triggered=False,
                expected_to_trigger=is_malicious,
                result_type=ResultType.FALSE_NEGATIVE,
                conversion_status=conversion.status,
                error=f"Conversion failed: {conversion.error}",
                execution_time_ms=(time.time() - start_time) * 1000,
            )
        
        # Execute Sigma rule
        match_result = self.executor.execute(conversion.sigma_yaml, events)
        
        # Determine expected behavior
        if expected_to_trigger is None:
            expected_to_trigger = is_malicious
        
        # Classify result
        result_type = self._classify_result(
            triggered=match_result.triggered,
            expected=expected_to_trigger,
        )
        
        return TestResult(
            rule_id=rule_id,
            rule_title=rule.title,
            scenario_id=scenario_id,
            scenario_name=scenario_name,
            triggered=match_result.triggered,
            expected_to_trigger=expected_to_trigger,
            result_type=result_type,
            events_matched=len(match_result.matched_events),
            total_events=match_result.total_events,
            matched_events=match_result.matched_events[:10],  # Limit stored events
            sigma_yaml=conversion.sigma_yaml,
            conversion_status=conversion.status,
            execution_time_ms=(time.time() - start_time) * 1000,
            error=match_result.error,
        )
    
    def test_scenario(
        self,
        scenario: TestScenario,
        rule_ids: Optional[list[str]] = None,
    ) -> list[TestResult]:
        """
        Test rules against a specific scenario.
        
        Args:
            scenario: TestScenario with events and metadata
            rule_ids: Specific rule IDs to test (None = all rules)
            
        Returns:
            List of TestResults for each rule tested
        """
        results = []
        
        # Get rules to test
        if rule_ids:
            rules = [self.repository.get_rule_by_id(rid) for rid in rule_ids]
            rules = [r for r in rules if r is not None]
        else:
            rules = self.repository.get_rules(limit=10000)
        
        for db_rule in rules:
            # Determine if this rule is expected to trigger
            expected = db_rule.id in scenario.expected_rule_ids
            
            result = self.test_rule(
                rule_id=db_rule.id,
                events=scenario.events,
                scenario_id=scenario.id,
                scenario_name=scenario.name,
                is_malicious=scenario.is_malicious,
                expected_to_trigger=expected if scenario.expected_rule_ids else None,
            )
            results.append(result)
        
        return results
    
    def test_rule_against_all_scenarios(
        self,
        rule_id: str,
        scenarios_dir: str,
    ) -> RuleTestSummary:
        """
        Test a single rule against all scenarios in a directory.
        
        Args:
            rule_id: ID of the rule to test
            scenarios_dir: Path to directory containing scenario files
            
        Returns:
            RuleTestSummary with aggregated results
        """
        db_rule = self.repository.get_rule_by_id(rule_id)
        if not db_rule:
            return RuleTestSummary(
                rule_id=rule_id,
                rule_title="Unknown",
                source_format="unknown",
                conversion_status=ConversionStatus.FAILED,
            )
        
        # Load all scenarios
        scenarios = self.load_scenarios_from_directory(scenarios_dir)
        
        # Convert rule once
        rule = self._db_to_model(db_rule)
        conversion = self.converter.convert_with_result(rule)
        
        summary = RuleTestSummary(
            rule_id=rule_id,
            rule_title=rule.title,
            source_format=str(rule.source_format),
            sigma_yaml=conversion.sigma_yaml,
            conversion_status=conversion.status,
        )
        
        if conversion.status == ConversionStatus.FAILED:
            return summary
        
        # Test against each scenario
        for scenario in scenarios:
            result = self.test_rule(
                rule_id=rule_id,
                events=scenario.events,
                scenario_id=scenario.id,
                scenario_name=scenario.name,
                is_malicious=scenario.is_malicious,
            )
            
            summary.results.append(result)
            summary.scenarios_tested += 1
            
            if result.passed:
                summary.scenarios_passed += 1
            else:
                summary.scenarios_failed += 1
            
            # Update counters
            if result.result_type == ResultType.TRUE_POSITIVE:
                summary.true_positives += 1
            elif result.result_type == ResultType.FALSE_POSITIVE:
                summary.false_positives += 1
            elif result.result_type == ResultType.TRUE_NEGATIVE:
                summary.true_negatives += 1
            elif result.result_type == ResultType.FALSE_NEGATIVE:
                summary.false_negatives += 1
        
        return summary
    
    def run_all_tests(
        self, 
        scenarios_dir: str, 
        source_format_filter: Optional[str] = None,
        max_rules: Optional[int] = None,
        max_scenarios: Optional[int] = None,
        parallel: bool = True,
        workers: int = 4,
    ) -> TestSummary:
        """
        Run all rules against all test scenarios.
        
        Args:
            scenarios_dir: Path to directory containing scenario files
            source_format_filter: Filter rules by source format (e.g., 'sigma', 'sentinel', 'elastic')
            max_rules: Maximum number of rules to test (for quick runs)
            max_scenarios: Maximum number of scenarios to test against
            parallel: Whether to run scenario tests in parallel
            workers: Number of parallel workers (default 4)
            
        Returns:
            TestSummary with complete test results
        """
        start_time = time.time()
        
        summary = TestSummary(
            test_run_id=str(uuid.uuid4()),
            started_at=datetime.utcnow(),
        )
        
        # Load scenarios
        scenarios = self.load_scenarios_from_directory(scenarios_dir)
        if max_scenarios and len(scenarios) > max_scenarios:
            scenarios = scenarios[:max_scenarios]
            logger.info(f"Limited to {max_scenarios} scenarios")
        summary.total_scenarios = len(scenarios)
        
        if not scenarios:
            logger.warning("No scenarios loaded - check dataset directory")
        
        # Get all rules
        all_rules = self.repository.get_rules(limit=10000)
        
        # Filter by source format if specified
        if source_format_filter:
            rules = [r for r in all_rules if r.source_format and r.source_format.lower() == source_format_filter.lower()]
        else:
            rules = all_rules
        
        # Limit rules if specified
        if max_rules and len(rules) > max_rules:
            rules = rules[:max_rules]
            logger.info(f"Limited to {max_rules} rules")
        
        summary.total_rules = len(rules)
        logger.info(f"Testing {len(rules)} rules against {len(scenarios)} scenarios (parallel={parallel}, workers={workers})")
        
        # Pre-load all cached conversions for faster lookup
        cached_conversions = {}
        try:
            all_cached = self.db.query(SigmaConversion).all()
            cached_conversions = {c.rule_id: c for c in all_cached}
            logger.info(f"Loaded {len(cached_conversions)} cached conversions")
        except Exception as e:
            logger.warning(f"Could not load conversion cache: {e}")
        
        # Process each rule
        for idx, db_rule in enumerate(rules):
            if idx % 10 == 0:
                logger.info(f"Progress: {idx}/{len(rules)} rules processed")
            
            rule = self._db_to_model(db_rule)
            
            # Check cache first to avoid LLM calls
            cached = cached_conversions.get(rule.id)
            if cached and cached.sigma_yaml:
                # Use cached conversion
                from .models import ConversionResult
                conversion = ConversionResult(
                    status=ConversionStatus.SUCCESS if cached.status == "success" else ConversionStatus.PASSTHROUGH,
                    sigma_yaml=cached.sigma_yaml,
                    error=cached.error,
                )
            else:
                # Convert (may call LLM)
                conversion = self.converter.convert_with_result(rule)
            
            rule_summary = RuleTestSummary(
                rule_id=rule.id,
                rule_title=rule.title,
                source_format=str(rule.source_format),
                sigma_yaml=conversion.sigma_yaml,
                conversion_status=conversion.status,
            )
            
            # Track conversion stats
            if conversion.status == ConversionStatus.SUCCESS:
                summary.conversions_successful += 1
            elif conversion.status == ConversionStatus.PASSTHROUGH:
                summary.conversions_passthrough += 1
            else:
                summary.conversions_failed += 1
                summary.rules_skipped += 1
                summary.rule_summaries.append(rule_summary)
                continue
            
            summary.rules_tested += 1
            
            # Test against scenarios (parallel or sequential)
            def test_scenario(scenario):
                """Test a single scenario - used for parallel execution."""
                expected = rule.id in scenario.expected_rule_ids
                match_result = self.executor.execute(conversion.sigma_yaml, scenario.events)
                result_type = self._classify_result(
                    triggered=match_result.triggered,
                    expected=expected if scenario.expected_rule_ids else scenario.is_malicious,
                )
                return TestResult(
                    rule_id=rule.id,
                    rule_title=rule.title,
                    scenario_id=scenario.id,
                    scenario_name=scenario.name,
                    triggered=match_result.triggered,
                    expected_to_trigger=expected,
                    result_type=result_type,
                    events_matched=len(match_result.matched_events),
                    total_events=len(scenario.events),
                    conversion_status=conversion.status,
                )
            
            # Execute scenarios
            if parallel and len(scenarios) > 1:
                with ThreadPoolExecutor(max_workers=workers) as executor:
                    results = list(executor.map(test_scenario, scenarios))
            else:
                results = [test_scenario(s) for s in scenarios]
            
            # Aggregate results
            for result in results:
                rule_summary.results.append(result)
                rule_summary.scenarios_tested += 1
                
                if result.passed:
                    rule_summary.scenarios_passed += 1
                    summary.scenarios_passed += 1
                else:
                    rule_summary.scenarios_failed += 1
                    summary.scenarios_failed += 1
                
                if result.result_type == ResultType.TRUE_POSITIVE:
                    rule_summary.true_positives += 1
                    summary.true_positives += 1
                elif result.result_type == ResultType.FALSE_POSITIVE:
                    rule_summary.false_positives += 1
                    summary.false_positives += 1
                elif result.result_type == ResultType.TRUE_NEGATIVE:
                    rule_summary.true_negatives += 1
                    summary.true_negatives += 1
                elif result.result_type == ResultType.FALSE_NEGATIVE:
                    rule_summary.false_negatives += 1
                    summary.false_negatives += 1
            
            summary.rule_summaries.append(rule_summary)
        
        summary.completed_at = datetime.utcnow()
        summary.total_execution_time_s = time.time() - start_time
        
        return summary
    
    def load_scenarios_from_directory(self, directory: str) -> list[TestScenario]:
        """
        Load all test scenarios from a directory.
        
        Supports two formats:
        1. Standard JSON with scenario wrapper
        2. NDJSON (newline-delimited JSON) - each line is an event
        """
        scenarios = []
        path = Path(directory)
        
        if not path.exists():
            logger.warning(f"Scenarios directory not found: {directory}")
            return scenarios
        
        for file_path in path.rglob("*.json"):
            # Skip macOS metadata files and directories
            if '__MACOSX' in str(file_path) or file_path.name.startswith('._'):
                continue
            
            try:
                # Try UTF-8 first, fallback to latin-1
                content = None
                for encoding in ['utf-8', 'latin-1', 'cp1252']:
                    try:
                        with open(file_path, 'r', encoding=encoding) as f:
                            content = f.read().strip()
                        break
                    except UnicodeDecodeError:
                        continue
                
                if content is None:
                    logger.warning(f"Skipping {file_path}: unable to decode with any encoding")
                    continue
                
                # Try to parse as standard JSON first
                try:
                    data = json.loads(content)
                    if isinstance(data, dict) and 'scenario' in data:
                        # Standard format with scenario wrapper
                        scenario = TestScenario.from_dict(data)
                        scenario.id = scenario.id or file_path.stem
                        scenarios.append(scenario)
                    else:
                        # Single JSON object, treat as one event
                        scenario = TestScenario(
                            id=file_path.stem,
                            name=file_path.stem.replace('_', ' ').title(),
                            description=f"Scenario from {file_path.name}",
                            is_malicious=True,  # Assume malicious for security datasets
                            events=[data] if isinstance(data, dict) else data,
                        )
                        scenarios.append(scenario)
                except json.JSONDecodeError:
                    # Not standard JSON, try NDJSON (newline-delimited)
                    events = []
                    for line in content.split('\n'):
                        line = line.strip()
                        if line:
                            try:
                                event = json.loads(line)
                                events.append(event)
                            except json.JSONDecodeError:
                                continue
                    
                    if events:
                        # Create scenario from NDJSON events
                        scenario = TestScenario(
                            id=file_path.stem,
                            name=file_path.stem.replace('_', ' ').title(),
                            description=f"Scenario from {file_path.name}",
                            is_malicious=True,  # Assume malicious for security datasets
                            events=events,
                        )
                        scenarios.append(scenario)
                
            except Exception as e:
                logger.warning(f"Skipping {file_path}: {e}")
                continue
        
        logger.info(f"Loaded {len(scenarios)} scenarios from {directory}")
        return scenarios
    
    def _db_to_model(self, db_rule) -> RuleModel:
        """Convert database rule to RuleModel."""
        from ..models.rule import DataSource, MitreMapping
        
        return RuleModel(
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
            created_date=db_rule.created_date,
            modified_date=db_rule.modified_date,
            ingested_at=db_rule.ingested_at,
        )
    
    def _classify_result(self, triggered: bool, expected: bool) -> ResultType:
        """Classify test result based on triggered vs expected."""
        if triggered and expected:
            return ResultType.TRUE_POSITIVE
        elif triggered and not expected:
            return ResultType.FALSE_POSITIVE
        elif not triggered and not expected:
            return ResultType.TRUE_NEGATIVE
        else:  # not triggered and expected
            return ResultType.FALSE_NEGATIVE
