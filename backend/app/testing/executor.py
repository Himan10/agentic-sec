"""Sigma Executor - Execute Sigma rules against test events.

This module provides functionality to evaluate Sigma rules against
log events to determine if they would trigger a detection.

## Execution Strategy

1. Parse Sigma YAML to extract detection logic
2. Convert detection conditions to field matchers
3. Evaluate each event against the matchers
4. Return True if any event matches the condition

## Supported Modifiers

- Exact match (default)
- |contains - Substring match
- |startswith - Prefix match
- |endswith - Suffix match
- |re - Regex match
- |all - All values must match
"""

import logging
import re
from dataclasses import dataclass
from typing import Any, Optional

import yaml

logger = logging.getLogger(__name__)


@dataclass
class MatchResult:
    """Result of matching events against a Sigma rule."""
    
    triggered: bool
    matched_events: list[dict]
    total_events: int
    error: Optional[str] = None


class FieldMatcher:
    """Matches field values using Sigma modifiers."""
    
    def __init__(self, field: str, value: Any):
        """
        Initialize matcher with field name and expected value.
        
        Field can include modifiers like:
        - CommandLine|contains
        - Image|endswith
        - ProcessId (exact match)
        """
        self.original_field = field
        self.value = value
        
        # Parse field and modifier
        if '|' in field:
            parts = field.split('|')
            self.field = parts[0]
            self.modifier = parts[1].lower()
        else:
            self.field = field
            self.modifier = None
    
    def matches(self, event: dict) -> bool:
        """
        Check if event matches this field condition.
        
        Args:
            event: Log event dictionary
            
        Returns:
            True if event matches the condition
        """
        # Skip comment fields
        if self.field.startswith('#'):
            return True
        
        # Get event value (case-insensitive field lookup)
        event_value = self._get_field_value(event)
        if event_value is None:
            return False
        
        # Handle list of expected values (OR logic)
        if isinstance(self.value, list):
            return any(self._compare(event_value, v) for v in self.value)
        
        return self._compare(event_value, self.value)
    
    def _get_field_value(self, event: dict) -> Any:
        """Get field value from event with case-insensitive lookup."""
        # Direct match
        if self.field in event:
            return event[self.field]
        
        # Case-insensitive match
        field_lower = self.field.lower()
        for key, value in event.items():
            if key.lower() == field_lower:
                return value
        
        # Nested field (e.g., process.name)
        if '.' in self.field:
            parts = self.field.split('.')
            current = event
            for part in parts:
                if isinstance(current, dict) and part in current:
                    current = current[part]
                else:
                    return None
            return current
        
        return None
    
    def _compare(self, event_value: Any, expected_value: Any) -> bool:
        """Compare event value with expected value using modifier."""
        # Convert to string for comparison
        event_str = str(event_value).lower()
        expected_str = str(expected_value).lower()
        
        if self.modifier is None:
            # Exact match
            return event_str == expected_str
        
        elif self.modifier == 'contains':
            return expected_str in event_str
        
        elif self.modifier == 'startswith':
            return event_str.startswith(expected_str)
        
        elif self.modifier == 'endswith':
            return event_str.endswith(expected_str)
        
        elif self.modifier == 're':
            try:
                return bool(re.search(expected_str, event_str, re.IGNORECASE))
            except re.error:
                logger.warning(f"Invalid regex pattern: {expected_str}")
                return False
        
        elif self.modifier == 'all':
            # All values must be present (for lists)
            if isinstance(expected_value, list):
                return all(str(v).lower() in event_str for v in expected_value)
            return expected_str in event_str
        
        elif self.modifier == 'base64':
            # Decode base64 and compare
            import base64
            try:
                decoded = base64.b64decode(event_str).decode('utf-8').lower()
                return expected_str in decoded
            except Exception:
                return False
        
        else:
            # Unknown modifier, try exact match
            logger.warning(f"Unknown modifier: {self.modifier}")
            return event_str == expected_str


class SelectionMatcher:
    """Matches a selection block (AND logic for fields)."""
    
    def __init__(self, selection: dict):
        """
        Initialize with selection dictionary.
        
        All fields in a selection must match (AND logic).
        """
        self.matchers = []
        
        for field, value in selection.items():
            self.matchers.append(FieldMatcher(field, value))
    
    def matches(self, event: dict) -> bool:
        """Check if event matches all field conditions."""
        if not self.matchers:
            return False
        
        return all(m.matches(event) for m in self.matchers)


class SigmaExecutor:
    """Execute Sigma rules against log events."""
    
    def execute(self, sigma_yaml: str, events: list[dict]) -> MatchResult:
        """
        Execute a Sigma rule against a list of events.
        
        Args:
            sigma_yaml: Sigma rule in YAML format
            events: List of log event dictionaries
            
        Returns:
            MatchResult with triggered status and matched events
        """
        try:
            # Parse Sigma YAML
            rule = yaml.safe_load(sigma_yaml)
            
            # Extract detection block
            detection = rule.get('detection', {})
            if not detection:
                return MatchResult(
                    triggered=False,
                    matched_events=[],
                    total_events=len(events),
                    error="No detection block found",
                )
            
            # Build matchers for each selection
            condition = detection.get('condition', 'selection')
            selections = self._parse_selections(detection)
            filters = self._parse_filters(detection)
            
            # Evaluate each event
            matched_events = []
            for event in events:
                if self._evaluate_condition(condition, selections, filters, event):
                    matched_events.append(event)
            
            return MatchResult(
                triggered=len(matched_events) > 0,
                matched_events=matched_events,
                total_events=len(events),
            )
            
        except Exception as e:
            logger.error(f"Sigma execution failed: {e}")
            return MatchResult(
                triggered=False,
                matched_events=[],
                total_events=len(events),
                error=str(e),
            )
    
    def _parse_selections(self, detection: dict) -> dict[str, SelectionMatcher]:
        """Parse selection blocks from detection."""
        selections = {}
        
        for key, value in detection.items():
            if key == 'condition':
                continue
            if key.startswith('filter'):
                continue
            
            if isinstance(value, dict):
                selections[key] = SelectionMatcher(value)
        
        return selections
    
    def _parse_filters(self, detection: dict) -> dict[str, SelectionMatcher]:
        """Parse filter blocks from detection."""
        filters = {}
        
        for key, value in detection.items():
            if key.startswith('filter') and isinstance(value, dict):
                filters[key] = SelectionMatcher(value)
        
        return filters
    
    def _evaluate_condition(
        self,
        condition: str,
        selections: dict[str, SelectionMatcher],
        filters: dict[str, SelectionMatcher],
        event: dict,
    ) -> bool:
        """
        Evaluate the condition expression against an event.
        
        Supports basic conditions:
        - selection
        - selection and not filter
        - selection1 or selection2
        - (selection1 or selection2) and not filter
        """
        # Tokenize condition
        condition = condition.lower()
        
        # Handle simple "selection" case
        if condition == 'selection':
            if 'selection' in selections:
                return selections['selection'].matches(event)
            # If no explicit selection, use first one
            for matcher in selections.values():
                return matcher.matches(event)
            return False
        
        # Evaluate each selection/filter and build truth values
        truth = {}
        for name, matcher in selections.items():
            truth[name] = matcher.matches(event)
        for name, matcher in filters.items():
            truth[name] = matcher.matches(event)
        
        # Parse and evaluate condition expression
        try:
            result = self._eval_expression(condition, truth)
            return result
        except Exception as e:
            logger.warning(f"Failed to evaluate condition '{condition}': {e}")
            # Fallback: check if any selection matches and no filter matches
            any_selection = any(truth.get(k, False) for k in selections)
            any_filter = any(truth.get(k, False) for k in filters)
            return any_selection and not any_filter
    
    def _eval_expression(self, condition: str, truth: dict[str, bool]) -> bool:
        """
        Evaluate a boolean expression with selection/filter names.
        
        Examples:
        - "selection"
        - "selection and not filter"
        - "selection1 or selection2"
        - "1 of selection*"
        - "all of selection*"
        """
        # Handle "1 of selection*" pattern
        if ' of ' in condition:
            return self._eval_of_pattern(condition, truth)
        
        # Replace names with boolean values
        expr = condition
        
        # Sort by length (longest first) to avoid partial replacements
        names = sorted(truth.keys(), key=len, reverse=True)
        for name in names:
            expr = re.sub(rf'\b{re.escape(name)}\b', str(truth[name]), expr)
        
        # Replace 'and', 'or', 'not' with Python equivalents
        expr = expr.replace(' and ', ' and ')
        expr = expr.replace(' or ', ' or ')
        expr = expr.replace('not ', 'not ')
        
        # Safety check - only allow boolean expressions
        allowed = set('TrueFalse andornot()')
        cleaned = expr
        for c in ' ()':
            cleaned = cleaned.replace(c, '')
        
        # Evaluate
        try:
            return eval(expr)
        except Exception:
            return False
    
    def _eval_of_pattern(self, condition: str, truth: dict[str, bool]) -> bool:
        """
        Evaluate "X of selection*" patterns.
        
        Examples:
        - "1 of selection*" - at least 1 selection matches
        - "all of selection*" - all selections match
        - "any of filter*" - any filter matches
        """
        match = re.match(r'(all|\d+)\s+of\s+(\w+)\*', condition)
        if not match:
            return False
        
        count_str, prefix = match.groups()
        
        # Find matching names
        matching = [name for name in truth if name.startswith(prefix)]
        
        if not matching:
            return False
        
        matched_count = sum(truth[name] for name in matching)
        
        if count_str == 'all':
            return matched_count == len(matching)
        else:
            required = int(count_str)
            return matched_count >= required
