// Rule types matching backend models

export interface Rule {
  id: string;
  title: string;
  description: string;
  severity: string;
  source_format: string;
  source_file: string;
  raw_content: string;
  query: string;
  query_language: string;
  mitre_tactics: string[];
  mitre_techniques: string[];
  author: string;
  references: string[];
  status: string;
  tags: string[];
  created_date: string;
  modified_date: string;
  ingested_at: string;
  mitre_mappings: MitreMapping[];
  data_sources: DataSource[];
}

export interface MitreMapping {
  technique_id: string;
  technique_name: string;
  tactic: string;
}

export interface DataSource {
  category: string;
  product: string;
  service: string;
}

// API response types
export interface RulesResponse {
  rules: Rule[];
  total: number;
  page: number;
  page_size: number;
}

export interface FilterValues {
  severities: string[];
  formats: string[];
  tactics: string[];
  techniques: string[];
  platforms: string[];
  statuses: string[];
  tags: string[];
}

// Testing types
export interface Dataset {
  id: string;
  path: string;
  type: string;
  platform: string;
  tactic: string;
  data_type: string;
  format: string;
  size_bytes: number;
}

export interface DatasetsResponse {
  count: number;
  dataset_path: string;
  platforms: string[];
  tactics: string[];
  datasets: Dataset[];
}

export interface TestResult {
  rule_title: string;
  triggered: boolean;
  expected_to_trigger: boolean;
  result_type: string;
  result_explanation?: string;
  passed: boolean;
  events_matched: number;
  total_events: number;
  sigma_yaml?: string;
  execution_time_ms: number;
  error?: string;
}

export interface CoverageInfo {
  total_rules: number;
  format_distribution: Record<string, number>;
  llm_configured: boolean;
  dataset: {
    path: string;
    exists: boolean;
    atomic_json_files: number;
    compound_json_files: number;
  };
}

// Analytics types
export interface AnalyticsSummary {
  total_rules: number;
  by_format: Record<string, number>;
  by_severity: Record<string, number>;
  total_tactics: number;
  total_techniques: number;
  latest_ingestion: string;
}

export interface MitreCoverage {
  tactics: TacticCoverage[];
  total_techniques_covered: number;
  total_tactics_covered: number;
}

export interface TacticCoverage {
  tactic_id: string;
  tactic_name: string;
  techniques: TechniqueCoverage[];
  rule_count: number;
}

export interface TechniqueCoverage {
  technique_id: string;
  technique_name: string;
  rule_count: number;
}

// Review Board types
export type ReviewVerdict = 'approve' | 'needs_work' | 'reject';
export type CardType =
  | 'logic_gap'
  | 'false_positive_risk'
  | 'evasion_risk'
  | 'performance'
  | 'coverage_gap'
  | 'improvement'
  | 'duplicate_alert';
export type CardSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface ReviewAction {
  label: string;
  type: 'apply_rewrite' | 'dismiss';
}

export interface ReviewCard {
  id: string;
  type: CardType;
  severity: CardSeverity;
  title: string;
  body: string;
  line_hint: string | null;
  actions: ReviewAction[];
}

export interface TestScenario {
  id: string;
  name: string;
  expected: 'match' | 'no_match';
  event_fields: Record<string, string>;
}

export interface ReviewManifest {
  rule_id: string;
  rule_title: string;
  verdict: ReviewVerdict;
  verdict_reason: string;
  confidence: number;
  summary: string;
  cards: ReviewCard[];
  raw_content: string;
  suggested_rewrite: {
    available: boolean;
    explanation: string;
    improved: string;
  };
  test_scenarios: TestScenario[];
  mitre_notes: {
    techniques_covered: string[];
    gaps: string[];
  };
  classification: {
    classification: string;
    confidence: number;
    reasoning: string;
    indicators: string[];
  };
  duplicates_found: number;
  generated_at: number;
}
