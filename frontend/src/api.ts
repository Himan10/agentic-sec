// API client for Angetic.sec backend

import type {
  Rule,
  RulesResponse,
  FilterValues,
  DatasetsResponse,
  TestResult,
  CoverageInfo,
  AnalyticsSummary,
  MitreCoverage,
  ReviewManifest,
} from './types';

const API_BASE = '/api/v1';

// Generic fetch wrapper
async function fetchApi<T>(endpoint: string, options?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${endpoint}`, {
    headers: {
      'Content-Type': 'application/json',
      ...options?.headers,
    },
    ...options,
  });

  if (!response.ok) {
    const error = await response.json().catch(() => ({ detail: response.statusText }));
    throw new Error(error.detail || `API Error: ${response.status}`);
  }

  return response.json();
}

// Rules API
export async function getRules(params: {
  page?: number;
  page_size?: number;
  search?: string;
  severity?: string;
  source_format?: string;
  tactic?: string;
  technique?: string;
  tag?: string;
}): Promise<RulesResponse> {
  const { page = 1, page_size = 20, ...filters } = params;
  
  // Convert page/page_size to skip/limit for backend
  const skip = (page - 1) * page_size;
  const limit = page_size;
  
  const searchParams = new URLSearchParams();
  searchParams.set('skip', String(skip));
  searchParams.set('limit', String(limit));
  
  // Map frontend filter names to backend params
  if (filters.search) searchParams.set('search', filters.search);
  if (filters.severity) searchParams.set('severity', filters.severity);
  if (filters.source_format) searchParams.set('source_format', filters.source_format);
  if (filters.tactic) searchParams.set('mitre_tactic', filters.tactic);
  if (filters.technique) searchParams.set('mitre_technique', filters.technique);
  if (filters.tag) searchParams.set('tag', filters.tag);
  
  // Backend returns array directly, wrap in expected format
  const rules = await fetchApi<Rule[]>(`/rules?${searchParams}`);
  
  return {
    rules,
    total: rules.length < limit ? skip + rules.length : skip + limit + 1, // Estimate total
    page,
    page_size,
  };
}

export async function getRule(id: string): Promise<Rule> {
  return fetchApi<Rule>(`/rules/${id}`);
}

export async function getFilterValues(): Promise<FilterValues> {
  // API returns different field names, transform to expected format
  const data = await fetchApi<{
    severities?: string[];
    source_formats?: string[];
    statuses?: string[];
    tags?: string[];
    mitre_tactics?: Record<string, number>;
    mitre_techniques?: Record<string, { id: string; name?: string; count: number }>;
  }>('/search/filters');
  
  return {
    severities: data.severities || [],
    formats: data.source_formats || [],
    tactics: data.mitre_tactics ? Object.keys(data.mitre_tactics) : [],
    techniques: data.mitre_techniques ? Object.keys(data.mitre_techniques) : [],
    platforms: [], // Not available in current API
    statuses: data.statuses || [],
    tags: data.tags || [],
  };
}

// Analytics API
export async function getAnalyticsSummary(): Promise<AnalyticsSummary> {
  return fetchApi<AnalyticsSummary>('/analytics/summary');
}

export async function getMitreCoverage(): Promise<MitreCoverage> {
  return fetchApi<MitreCoverage>('/analytics/coverage');
}

// Testing API
export async function getDatasets(params?: {
  platform?: string;
  tactic?: string;
  limit?: number;
}): Promise<DatasetsResponse> {
  const searchParams = new URLSearchParams();
  if (params) {
    Object.entries(params).forEach(([key, value]) => {
      if (value !== undefined) {
        searchParams.set(key, String(value));
      }
    });
  }
  const query = searchParams.toString();
  return fetchApi<DatasetsResponse>(`/testing/datasets${query ? `?${query}` : ''}`);
}

export async function getDatasetEvents(
  datasetId: string,
  limit?: number
): Promise<{ dataset_id: string; file_path: string; event_count: number; events: Record<string, unknown>[] }> {
  const query = limit ? `?limit=${limit}` : '';
  return fetchApi(`/testing/datasets/${datasetId}/events${query}`);
}

export async function getCoverage(): Promise<CoverageInfo> {
  return fetchApi<CoverageInfo>('/testing/coverage');
}

export async function testRuleDirect(
  rule: Record<string, unknown>,
  events: Record<string, unknown>[],
  isMalicious: boolean = true
): Promise<TestResult> {
  return fetchApi<TestResult>('/testing/test-direct', {
    method: 'POST',
    body: JSON.stringify({
      rule,
      events,
      is_malicious: isMalicious,
    }),
  });
}

export async function convertRuleDirect(
  rule: Record<string, unknown>
): Promise<{ status: string; sigma_yaml?: string; error?: string }> {
  return fetchApi('/testing/convert-direct', {
    method: 'POST',
    body: JSON.stringify({ rule }),
  });
}

// Review Board API
export async function reviewRule(ruleId: string): Promise<ReviewManifest> {
  return fetchApi<ReviewManifest>(`/review/${ruleId}`, { method: 'POST' });
}
