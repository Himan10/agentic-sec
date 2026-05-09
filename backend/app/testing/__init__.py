"""Rule Testing Engine - Test detection rules against sample datasets.

This module provides functionality to:
1. Convert any rule format to Sigma (using LLM for complex queries)
2. Execute Sigma rules against test events
3. Generate test reports with TP/FP/TN/FN metrics

"""

from .models import TestResult, TestScenario, ResultType, TestSummary
from .sigma_converter import SigmaConverter
from .executor import SigmaExecutor
from .test_runner import TestRunner

__all__ = [
    "SigmaConverter",
    "SigmaExecutor", 
    "TestRunner",
    "TestResult",
    "TestScenario",
    "ResultType",
    "TestSummary",
]
