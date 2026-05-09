import { useEffect, useState } from 'react';

const API_BASE = '/api/v1';

interface RuleClassification {
  rule_id: string;
  title: string;
  classification: string;
  confidence: number;
  reasoning: string;
  indicators: string[];
  classified_at?: string;
}

interface ClassificationResponse {
  total: number;
  showing: number;
  source?: string;
  rules: RuleClassification[];
}

interface SummaryData {
  total_classified: number;
  atomic_count: number;
  composite_count: number;
  unknown_count: number;
  source: string;
  last_updated: string | null;
}

interface DuplicateGroup {
  group_id: number;
  overlap_type: string;
  similarity_score: number;
  recommendation: string;
  rules: Array<{
    id: string;
    title: string;
    source_format: string;
  }>;
}

export default function AnalysisPage() {
  const [activeTab, setActiveTab] = useState<'summary' | 'atomic' | 'composite' | 'duplicates'>('summary');
  
  // Summary state
  const [summary, setSummary] = useState<SummaryData | null>(null);
  const [summaryLoading, setSummaryLoading] = useState(false);
  
  // Atomic rules state
  const [atomicRules, setAtomicRules] = useState<ClassificationResponse | null>(null);
  const [atomicLoading, setAtomicLoading] = useState(false);
  const [atomicError, setAtomicError] = useState<string | null>(null);
  
  // Composite rules state
  const [compositeRules, setCompositeRules] = useState<ClassificationResponse | null>(null);
  const [compositeLoading, setCompositeLoading] = useState(false);
  const [compositeError, setCompositeError] = useState<string | null>(null);
  
  // Refresh state
  const [refreshing, setRefreshing] = useState(false);
  const [refreshMessage, setRefreshMessage] = useState<string | null>(null);
  
  // Duplicates state
  const [duplicatesGroups, setDuplicatesGroups] = useState<DuplicateGroup[]>([]);
  const [duplicatesLoading, setDuplicatesLoading] = useState(false);
  const [duplicatesError, setDuplicatesError] = useState<string | null>(null);

  useEffect(() => {
    // Load summary and cached data on mount
    loadSummary();
    loadCachedAtomicRules();
    loadCachedCompositeRules();
  }, []);
  
  useEffect(() => {
    if (activeTab === 'duplicates') {
      loadDuplicatesData();
    }
  }, [activeTab]);

  const loadSummary = async () => {
    setSummaryLoading(true);
    try {
      const response = await fetch(`${API_BASE}/analysis/classification/cached/summary`);
      if (response.ok) {
        const data = await response.json();
        setSummary(data);
      }
    } catch (err) {
      console.error('Failed to load summary:', err);
    } finally {
      setSummaryLoading(false);
    }
  };

  const loadCachedAtomicRules = async () => {
    setAtomicLoading(true);
    setAtomicError(null);

    try {
      const response = await fetch(`${API_BASE}/analysis/classification/cached/atomic`);
      if (response.ok) {
        const data = await response.json();
        setAtomicRules(data);
      } else {
        setAtomicError('No cached data available');
      }
    } catch (err) {
      setAtomicError(err instanceof Error ? err.message : 'Failed to load atomic rules');
    } finally {
      setAtomicLoading(false);
    }
  };

  const loadCachedCompositeRules = async () => {
    setCompositeLoading(true);
    setCompositeError(null);

    try {
      const response = await fetch(`${API_BASE}/analysis/classification/cached/composite`);
      if (response.ok) {
        const data = await response.json();
        setCompositeRules(data);
      } else {
        setCompositeError('No cached data available');
      }
    } catch (err) {
      setCompositeError(err instanceof Error ? err.message : 'Failed to load composite rules');
    } finally {
      setCompositeLoading(false);
    }
  };

  const handleRefreshWithLLM = async () => {
    if (refreshing) return;
    
    setRefreshing(true);
    setRefreshMessage('Analyzing rules with AI... This may take several minutes.');

    try {
      const response = await fetch(`${API_BASE}/analysis/classification/refresh`, {
        method: 'POST',
      });
      
      if (response.ok) {
        const data = await response.json();
        setRefreshMessage(`Classification complete! ${data.atomic_count} atomic, ${data.composite_count} composite rules.`);
        
        // Reload all cached data
        await Promise.all([
          loadSummary(),
          loadCachedAtomicRules(),
          loadCachedCompositeRules(),
        ]);
        
        setTimeout(() => setRefreshMessage(null), 5000);
      } else {
        setRefreshMessage('Failed to refresh classification. Check LLM configuration.');
      }
    } catch (err) {
      setRefreshMessage('Error refreshing classification.');
    } finally {
      setRefreshing(false);
    }
  };

  const loadDuplicatesData = async () => {
    setDuplicatesLoading(true);
    setDuplicatesError(null);
    try {
      const response = await fetch(`${API_BASE}/analysis/duplicates`);
      if (response.ok) {
        const data = await response.json();
        // API returns { all_groups: [...], total_rules, total_overlap_groups }
        console.log('Duplicates API response:', data);
        setDuplicatesGroups(data.all_groups || []);
      } else {
        setDuplicatesError('Failed to load duplicates');
      }
    } catch (err) {
      console.error('Failed to load duplicates:', err);
      setDuplicatesError(err instanceof Error ? err.message : 'Failed to load duplicates');
    } finally {
      setDuplicatesLoading(false);
    }
  };

  const handleTabChange = (tab: 'summary' | 'atomic' | 'composite' | 'duplicates') => {
    setActiveTab(tab);
  };

  return (
    <div className="space-y-6">
      <div className="flex items-start justify-between">
        <div>
          <h1 className="text-2xl font-bold text-gray-900">Rule Classification Analysis</h1>
          <p className="text-gray-600 mt-1">
            AI-powered classification of rules into <strong>Atomic</strong> (single indicator) and <strong>Composite</strong> (multi-event correlation).
          </p>
        </div>
        <button
          onClick={handleRefreshWithLLM}
          disabled={refreshing}
          className={`px-4 py-2 rounded-lg text-sm font-medium flex items-center gap-2 ${
            refreshing
              ? 'bg-gray-200 text-gray-500 cursor-not-allowed'
              : 'bg-blue-600 text-white hover:bg-blue-700'
          }`}
        >
          {refreshing && (
            <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-white"></div>
          )}
          {refreshing ? 'Analyzing...' : 'Re-analyze with AI'}
        </button>
      </div>

      {/* Refresh Status Banner */}
      {refreshMessage && (
        <div className={`p-4 rounded-lg text-sm ${
          refreshing 
            ? 'bg-yellow-50 border border-yellow-200 text-yellow-800' 
            : 'bg-green-50 border border-green-200 text-green-800'
        }`}>
          {refreshing && (
            <div className="flex items-center gap-2">
              <div className="animate-spin rounded-full h-4 w-4 border-b-2 border-yellow-600"></div>
              {refreshMessage}
            </div>
          )}
          {!refreshing && refreshMessage}
        </div>
      )}

      {/* Info Banner */}
      <div className="bg-gray-50 border border-gray-200 rounded-lg p-4 text-sm text-gray-700">
        <strong>How it works:</strong> Rules are loaded from the database cache by default (fast). 
        Click <strong>"Re-analyze with AI"</strong> to trigger fresh LLM classification and update the cache.
        {summary?.last_updated && (
          <span className="ml-2 text-gray-500">
            Last analyzed: {new Date(summary.last_updated).toLocaleString()}
          </span>
        )}
      </div>

      {/* Tabs */}
      <div className="border-b border-gray-200">
        <div className="flex gap-4">
          <button
            onClick={() => handleTabChange('summary')}
            className={`py-2 px-4 border-b-2 text-sm font-medium transition-colors ${
              activeTab === 'summary'
                ? 'border-green-500 text-green-600'
                : 'border-transparent text-gray-500 hover:text-gray-700'
            }`}
          >
            Summary
          </button>
          <button
            onClick={() => handleTabChange('atomic')}
            className={`py-2 px-4 border-b-2 text-sm font-medium transition-colors ${
              activeTab === 'atomic'
                ? 'border-blue-500 text-blue-600'
                : 'border-transparent text-gray-500 hover:text-gray-700'
            }`}
          >
            Atomic Rules
            {atomicRules && atomicRules.total > 0 && (
              <span className="ml-2 px-2 py-0.5 bg-blue-100 text-blue-700 text-xs rounded">
                {atomicRules.total}
              </span>
            )}
          </button>
          <button
            onClick={() => handleTabChange('composite')}
            className={`py-2 px-4 border-b-2 text-sm font-medium transition-colors ${
              activeTab === 'composite'
                ? 'border-purple-500 text-purple-600'
                : 'border-transparent text-gray-500 hover:text-gray-700'
            }`}
          >
            Composite Rules
            {compositeRules && compositeRules.total > 0 && (
              <span className="ml-2 px-2 py-0.5 bg-purple-100 text-purple-700 text-xs rounded">
                {compositeRules.total}
              </span>
            )}
          </button>
          <button
            onClick={() => handleTabChange('duplicates')}
            className={`py-2 px-4 border-b-2 text-sm font-medium transition-colors ${
              activeTab === 'duplicates'
                ? 'border-orange-500 text-orange-600'
                : 'border-transparent text-gray-500 hover:text-gray-700'
            }`}
          >
            Duplicates & Overlaps
            {duplicatesGroups.length > 0 && (
              <span className="ml-2 px-2 py-0.5 bg-orange-100 text-orange-700 text-xs rounded">
                {duplicatesGroups.length}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Tab Content */}
      <div className="bg-white border border-gray-200 rounded-lg">
        {/* Summary Tab */}
        {activeTab === 'summary' && (
          <div className="p-6">
            <div className="mb-6">
              <h3 className="font-semibold text-gray-900 mb-1">Classification Summary</h3>
              <p className="text-sm text-gray-600">
                Overview of rule classification results from the database cache.
              </p>
            </div>

            {summaryLoading && (
              <div className="flex items-center justify-center py-8">
                <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-green-600"></div>
              </div>
            )}

            {!summaryLoading && summary && (
              <div className="space-y-6">
                {/* Stats Cards */}
                <div className="grid grid-cols-4 gap-4">
                  <div className="p-4 bg-gray-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-gray-900">
                      {summary.total_classified}
                    </div>
                    <div className="text-sm text-gray-600">Total Classified</div>
                  </div>
                  <div className="p-4 bg-blue-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-blue-600">
                      {summary.atomic_count}
                    </div>
                    <div className="text-sm text-gray-600">Atomic Rules</div>
                  </div>
                  <div className="p-4 bg-purple-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-purple-600">
                      {summary.composite_count}
                    </div>
                    <div className="text-sm text-gray-600">Composite Rules</div>
                  </div>
                  <div className="p-4 bg-gray-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-gray-500">
                      {summary.unknown_count}
                    </div>
                    <div className="text-sm text-gray-600">Unknown</div>
                  </div>
                </div>

                {/* Distribution Bar */}
                {summary.total_classified > 0 && (
                  <div>
                    <div className="text-sm font-medium text-gray-700 mb-2">Distribution</div>
                    <div className="h-4 bg-gray-200 rounded-full overflow-hidden flex">
                      <div 
                        className="bg-blue-500 h-full"
                        style={{ width: `${(summary.atomic_count / summary.total_classified) * 100}%` }}
                        title={`Atomic: ${summary.atomic_count}`}
                      />
                      <div 
                        className="bg-purple-500 h-full"
                        style={{ width: `${(summary.composite_count / summary.total_classified) * 100}%` }}
                        title={`Composite: ${summary.composite_count}`}
                      />
                      <div 
                        className="bg-gray-400 h-full"
                        style={{ width: `${(summary.unknown_count / summary.total_classified) * 100}%` }}
                        title={`Unknown: ${summary.unknown_count}`}
                      />
                    </div>
                    <div className="flex justify-between text-xs text-gray-500 mt-1">
                      <span>Atomic ({((summary.atomic_count / summary.total_classified) * 100).toFixed(1)}%)</span>
                      <span>Composite ({((summary.composite_count / summary.total_classified) * 100).toFixed(1)}%)</span>
                    </div>
                  </div>
                )}

                {/* Metadata */}
                <div className="border-t border-gray-200 pt-4">
                  <dl className="grid grid-cols-2 gap-4 text-sm">
                    <div>
                      <dt className="text-gray-500">Data Source</dt>
                      <dd className="font-medium text-gray-900 capitalize">{summary.source}</dd>
                    </div>
                    <div>
                      <dt className="text-gray-500">Last Updated</dt>
                      <dd className="font-medium text-gray-900">
                        {summary.last_updated 
                          ? new Date(summary.last_updated).toLocaleString()
                          : 'Never - Click "Re-analyze with AI" to start'
                        }
                      </dd>
                    </div>
                  </dl>
                </div>

                {/* Empty State */}
                {summary.total_classified === 0 && (
                  <div className="text-center py-8 bg-gray-50 rounded-lg">
                    <div className="text-gray-500 mb-4">No rules have been classified yet.</div>
                    <button
                      onClick={handleRefreshWithLLM}
                      disabled={refreshing}
                      className="px-4 py-2 bg-blue-600 text-white rounded-lg text-sm hover:bg-blue-700 disabled:opacity-50"
                    >
                      Run Initial Classification
                    </button>
                  </div>
                )}
              </div>
            )}
          </div>
        )}

        {/* Atomic Tab */}
        {activeTab === 'atomic' && (
          <div className="p-6">
            <div className="mb-4">
              <h3 className="font-semibold text-gray-900 mb-1">Atomic Rules</h3>
              <p className="text-sm text-gray-600">
                Single indicator detection (e.g., specific IP, file hash, process name) without temporal correlation.
              </p>
            </div>

            {atomicLoading && (
              <div className="flex flex-col items-center justify-center py-16">
                <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-blue-600 mb-4"></div>
                <div className="text-gray-600 font-medium">Loading cached atomic rules...</div>
              </div>
            )}

            {atomicError && !atomicLoading && (
              <div className="text-center py-8">
                <div className="text-gray-500 mb-4">{atomicError}</div>
                <button
                  onClick={handleRefreshWithLLM}
                  disabled={refreshing}
                  className="px-4 py-2 bg-blue-600 text-white rounded-lg text-sm hover:bg-blue-700 disabled:opacity-50"
                >
                  Run Classification
                </button>
              </div>
            )}

            {!atomicLoading && atomicRules && atomicRules.rules.length > 0 && (
              <div className="space-y-3">
                <div className="flex items-center justify-between mb-4">
                  <div className="text-sm text-gray-600">
                    Showing {atomicRules.showing} of {atomicRules.total} atomic rules
                    {atomicRules.source && (
                      <span className="ml-2 text-gray-400">(from {atomicRules.source})</span>
                    )}
                  </div>
                </div>

                <div className="space-y-3 max-h-[600px] overflow-y-auto">
                  {atomicRules.rules.map(rule => (
                    <div key={rule.rule_id} className="border border-gray-200 rounded-lg p-4 hover:bg-gray-50">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <h4 className="font-medium text-gray-900">{rule.title}</h4>
                          <p className="text-xs text-gray-500 mt-1 font-mono">{rule.rule_id}</p>
                        </div>
                        <div className="flex items-center gap-2 ml-4">
                          <span className="px-2 py-1 bg-blue-100 text-blue-700 text-xs rounded font-medium">
                            {(rule.confidence * 100).toFixed(0)}% confidence
                          </span>
                        </div>
                      </div>
                      
                      {rule.reasoning && (
                        <div className="mt-3 text-sm text-gray-700">
                          <strong>Reasoning:</strong> {rule.reasoning}
                        </div>
                      )}
                      
                      {rule.indicators && rule.indicators.length > 0 && (
                        <div className="mt-2">
                          <div className="text-xs text-gray-600 mb-1">Key Indicators:</div>
                          <div className="flex flex-wrap gap-1">
                            {rule.indicators.map((indicator, idx) => (
                              <span key={idx} className="px-2 py-0.5 bg-gray-100 text-gray-700 text-xs rounded">
                                {indicator}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {!atomicLoading && atomicRules && atomicRules.rules.length === 0 && (
              <div className="text-center py-8 text-gray-500">
                No atomic rules in cache. Click "Re-analyze with AI" to classify rules.
              </div>
            )}
          </div>
        )}

        {/* Composite Tab */}
        {activeTab === 'composite' && (
          <div className="p-6">
            <div className="mb-4">
              <h3 className="font-semibold text-gray-900 mb-1">Composite Rules</h3>
              <p className="text-sm text-gray-600">
                Multi-event correlation detecting attack behaviors and TTPs.
              </p>
            </div>

            {compositeLoading && (
              <div className="flex flex-col items-center justify-center py-16">
                <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-purple-600 mb-4"></div>
                <div className="text-gray-600 font-medium">Loading cached composite rules...</div>
              </div>
            )}

            {compositeError && !compositeLoading && (
              <div className="text-center py-8">
                <div className="text-gray-500 mb-4">{compositeError}</div>
                <button
                  onClick={handleRefreshWithLLM}
                  disabled={refreshing}
                  className="px-4 py-2 bg-purple-600 text-white rounded-lg text-sm hover:bg-purple-700 disabled:opacity-50"
                >
                  Run Classification
                </button>
              </div>
            )}

            {!compositeLoading && compositeRules && compositeRules.rules.length > 0 && (
              <div className="space-y-3">
                <div className="flex items-center justify-between mb-4">
                  <div className="text-sm text-gray-600">
                    Showing {compositeRules.showing} of {compositeRules.total} composite rules
                    {compositeRules.source && (
                      <span className="ml-2 text-gray-400">(from {compositeRules.source})</span>
                    )}
                  </div>
                </div>

                <div className="space-y-3 max-h-[600px] overflow-y-auto">
                  {compositeRules.rules.map(rule => (
                    <div key={rule.rule_id} className="border border-gray-200 rounded-lg p-4 hover:bg-gray-50">
                      <div className="flex items-start justify-between">
                        <div className="flex-1">
                          <h4 className="font-medium text-gray-900">{rule.title}</h4>
                          <p className="text-xs text-gray-500 mt-1 font-mono">{rule.rule_id}</p>
                        </div>
                        <div className="flex items-center gap-2 ml-4">
                          <span className="px-2 py-1 bg-purple-100 text-purple-700 text-xs rounded font-medium">
                            {(rule.confidence * 100).toFixed(0)}% confidence
                          </span>
                        </div>
                      </div>
                      
                      {rule.reasoning && (
                        <div className="mt-3 text-sm text-gray-700">
                          <strong>Reasoning:</strong> {rule.reasoning}
                        </div>
                      )}
                      
                      {rule.indicators && rule.indicators.length > 0 && (
                        <div className="mt-2">
                          <div className="text-xs text-gray-600 mb-1">Key Indicators:</div>
                          <div className="flex flex-wrap gap-1">
                            {rule.indicators.map((indicator, idx) => (
                              <span key={idx} className="px-2 py-0.5 bg-gray-100 text-gray-700 text-xs rounded">
                                {indicator}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {!compositeLoading && compositeRules && compositeRules.rules.length === 0 && (
              <div className="text-center py-8 text-gray-500">
                No composite rules in cache. Click "Re-analyze with AI" to classify rules.
              </div>
            )}
          </div>
        )}

        {/* Duplicates Tab */}
        {activeTab === 'duplicates' && (
          <div className="p-6">
            <div className="mb-6">
              <h3 className="font-semibold text-gray-900 mb-1">Duplicate Detection & Overlaps</h3>
              <p className="text-sm text-gray-600">
                Identify similar rules across different formats using TF-IDF similarity analysis.
              </p>
            </div>

            {duplicatesLoading && (
              <div className="flex flex-col items-center justify-center py-16">
                <div className="animate-spin rounded-full h-12 w-12 border-b-2 border-orange-600 mb-4"></div>
                <div className="text-gray-600">Loading duplicates...</div>
              </div>
            )}

            {duplicatesError && !duplicatesLoading && (
              <div className="text-center py-8">
                <div className="text-red-500 mb-4">{duplicatesError}</div>
                <button
                  onClick={loadDuplicatesData}
                  className="px-4 py-2 bg-orange-600 text-white rounded-lg text-sm hover:bg-orange-700"
                >
                  Retry
                </button>
              </div>
            )}

            {!duplicatesLoading && !duplicatesError && (
              <div className="space-y-6">
                {/* Summary Stats */}
                <div className="grid grid-cols-3 gap-4">
                  <div className="p-4 bg-orange-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-orange-600">
                      {duplicatesGroups.length}
                    </div>
                    <div className="text-sm text-gray-600">Overlap Groups</div>
                  </div>
                  <div className="p-4 bg-red-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-red-600">
                      {duplicatesGroups.reduce((acc, g) => acc + g.rules.length, 0)}
                    </div>
                    <div className="text-sm text-gray-600">Total Rules Involved</div>
                  </div>
                  <div className="p-4 bg-blue-50 rounded-lg text-center">
                    <div className="text-3xl font-bold text-blue-600">
                      {duplicatesGroups.filter(g => g.overlap_type === 'mitre_overlap').length}
                    </div>
                    <div className="text-sm text-gray-600">MITRE Overlaps</div>
                  </div>
                </div>

                {/* Overlap Groups */}
                {duplicatesGroups.length > 0 && (
                  <div>
                    <h4 className="font-medium text-gray-900 mb-3">
                      Overlap Groups ({duplicatesGroups.length} found)
                    </h4>
                    <div className="space-y-4 max-h-[600px] overflow-y-auto">
                      {duplicatesGroups.map((group) => (
                        <div key={group.group_id} className="border border-gray-200 rounded-lg p-4 bg-white hover:shadow-sm transition-shadow">
                          <div className="flex items-center justify-between mb-3">
                            <div className="flex items-center gap-2">
                              <h5 className="font-medium text-gray-900">Group #{group.group_id}</h5>
                              <span className={`px-2 py-1 text-xs rounded font-medium ${
                                group.overlap_type === 'mitre_overlap' 
                                  ? 'bg-blue-100 text-blue-700'
                                  : group.overlap_type === 'functional_overlap'
                                  ? 'bg-purple-100 text-purple-700'
                                  : 'bg-gray-100 text-gray-700'
                              }`}>
                                {group.overlap_type.replace('_', ' ')}
                              </span>
                            </div>
                            <span className="px-2 py-1 bg-orange-100 text-orange-700 text-xs rounded font-medium">
                              {(group.similarity_score * 100).toFixed(0)}% similar
                            </span>
                          </div>
                          
                          {/* Recommendation */}
                          <div className="mb-3 text-sm text-gray-600 bg-gray-50 p-2 rounded">
                            💡 {group.recommendation}
                          </div>
                          
                          {/* Rules in group */}
                          <div className="space-y-2">
                            {group.rules.map((rule) => (
                              <div key={rule.id} className="bg-gray-50 p-3 rounded border border-gray-200">
                                <div className="flex items-start justify-between">
                                  <div className="flex-1 min-w-0">
                                    <div className="font-medium text-gray-900 truncate">{rule.title}</div>
                                    <div className="text-xs text-gray-500 font-mono mt-1 truncate">{rule.id}</div>
                                  </div>
                                  <span className="ml-4 px-2 py-1 bg-blue-100 text-blue-700 text-xs rounded whitespace-nowrap">
                                    {rule.source_format}
                                  </span>
                                </div>
                              </div>
                            ))}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Empty State */}
                {duplicatesGroups.length === 0 && (
                  <div className="text-center py-12 bg-gray-50 rounded-lg">
                    <div className="text-gray-500 mb-2">No overlaps detected</div>
                    <p className="text-sm text-gray-400">All rules appear to be unique</p>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
