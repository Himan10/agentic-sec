import { useEffect, useState } from 'react';
import yaml from 'js-yaml';
import { getDatasets, getDatasetEvents, testRuleDirect, getCoverage } from '../api';
import type { Dataset, CoverageInfo, TestResult } from '../types';

const API_BASE = '/api/v1';


export default function TestingPage() {
  const [activeTab, setActiveTab] = useState<'test' | 'batch' | 'datasets' | 'coverage'>('test');

  return (
    <div>
      <h1 className="text-2xl font-bold text-gray-900 mb-6">Rule Testing</h1>

      {/* Tabs */}
      <div className="border-b border-gray-200 mb-6">
        <div className="flex gap-4">
          <TabButton active={activeTab === 'test'} onClick={() => setActiveTab('test')}>
            Test Rule
          </TabButton>
          <TabButton active={activeTab === 'batch'} onClick={() => setActiveTab('batch')}>
            Batch Test
          </TabButton>
          <TabButton active={activeTab === 'datasets'} onClick={() => setActiveTab('datasets')}>
            Datasets
          </TabButton>
          <TabButton active={activeTab === 'coverage'} onClick={() => setActiveTab('coverage')}>
            Coverage
          </TabButton>
        </div>
      </div>

      {activeTab === 'test' && <TestRuleTab />}
      {activeTab === 'batch' && <BatchTestTab />}
      {activeTab === 'datasets' && <DatasetsTab />}
      {activeTab === 'coverage' && <CoverageTab />}
    </div>
  );
}

function TabButton({
  active,
  onClick,
  children,
}: {
  active: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      onClick={onClick}
      className={`px-4 py-2 text-sm border-b-2 -mb-px ${
        active
          ? 'border-blue-600 text-blue-600 font-medium'
          : 'border-transparent text-gray-500 hover:text-gray-700'
      }`}
    >
      {children}
    </button>
  );
}

// Test Rule Tab
function TestRuleTab() {
  const [ruleYaml, setRuleYaml] = useState(SAMPLE_SIGMA_RULE);
  const [eventsJson, setEventsJson] = useState(SAMPLE_EVENTS);
  const [isMalicious, setIsMalicious] = useState(true);
  const [result, setResult] = useState<TestResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [generatingEvents, setGeneratingEvents] = useState(false);
  
  // Comment state
  const [showComments, setShowComments] = useState(false);
  const [ruleId, setRuleId] = useState('');
  const [commentAuthor, setCommentAuthor] = useState('');
  const [commentType, setCommentType] = useState('observation');
  const [commentText, setCommentText] = useState('');
  const [comments, setComments] = useState<any[]>([]);
  const [commentLoading, setCommentLoading] = useState(false);

  const runTest = async () => {
    setLoading(true);
    setError(null);
    setResult(null);

    try {
      // Parse Sigma YAML to object
      const rule = yaml.load(ruleYaml) as Record<string, unknown>;
      if (!rule || typeof rule !== 'object') {
        throw new Error('Invalid YAML: must be an object');
      }
      
      // Parse events JSON
      const events = JSON.parse(eventsJson);
      if (!Array.isArray(events)) {
        throw new Error('Events must be a JSON array');
      }
      
      const testResult = await testRuleDirect(rule, events, isMalicious);
      setResult(testResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Test failed');
    } finally {
      setLoading(false);
    }
  };

  const generateSampleEvents = async () => {
    if (!ruleYaml.trim()) {
      setError('Please enter a Sigma rule first');
      return;
    }
    
    setGeneratingEvents(true);
    setError(null);
    
    try {
      const response = await fetch(`${API_BASE}/testing/generate-events`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          sigma_yaml: ruleYaml,
          count: 3,
          include_benign: true,
        }),
      });
      
      const data = await response.json();
      
      if (data.error) {
        setError(data.error);
        return;
      }
      
      // Combine malicious and benign events, mark them
      const allEvents = [
        ...data.malicious_events.map((e: Record<string, unknown>) => ({ ...e, _test_expected: 'malicious' })),
        ...data.benign_events.map((e: Record<string, unknown>) => ({ ...e, _test_expected: 'benign' })),
      ];
      
      setEventsJson(JSON.stringify(allEvents, null, 2));
      setIsMalicious(true); // Default to testing malicious events
      
      // Show explanation briefly
      if (data.explanation) {
        setError(null);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate events');
    } finally {
      setGeneratingEvents(false);
    }
  };

  return (
    <div className="grid grid-cols-2 gap-6">
      {/* Input */}
      <div className="space-y-4">
        <div>
          <label className="block text-sm font-medium text-gray-700 mb-1">
            Sigma Rule (YAML)
          </label>
          <textarea
            value={ruleYaml}
            onChange={(e) => setRuleYaml(e.target.value)}
            className="w-full h-56 font-mono text-xs border border-gray-300 rounded p-2"
            placeholder="Enter Sigma rule in YAML format..."
          />
        </div>

        <div>
          <div className="flex justify-between items-center mb-1">
            <label className="block text-sm font-medium text-gray-700">
              Events (JSON Array)
            </label>
            <button
              onClick={generateSampleEvents}
              disabled={generatingEvents || !ruleYaml.trim()}
              className="text-xs bg-purple-100 text-purple-700 px-2 py-1 rounded hover:bg-purple-200 disabled:opacity-50 disabled:cursor-not-allowed flex items-center gap-1"
              title="Generate sample events using AI"
            >
              {generatingEvents ? (
                <>
                  <span className="animate-spin">⟳</span> Generating...
                </>
              ) : (
                <>✨ Generate with AI</>
              )}
            </button>
          </div>
          <textarea
            value={eventsJson}
            onChange={(e) => setEventsJson(e.target.value)}
            className="w-full h-48 font-mono text-xs border border-gray-300 rounded p-2"
            placeholder="Enter events JSON array..."
          />
        </div>

        <div className="flex items-center gap-4">
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={isMalicious}
              onChange={(e) => setIsMalicious(e.target.checked)}
              className="rounded"
            />
            Events are malicious (expect rule to trigger)
          </label>
        </div>

        <button
          onClick={runTest}
          disabled={loading}
          className="bg-blue-600 text-white px-4 py-2 rounded text-sm hover:bg-blue-700 disabled:opacity-50"
        >
          {loading ? 'Testing...' : 'Run Test'}
        </button>
      </div>

      {/* Results */}
      <div>
        <h3 className="text-sm font-medium text-gray-700 mb-2">Results</h3>
        
        {error && (
          <div className="bg-red-50 border border-red-200 text-red-700 p-4 rounded text-sm">
            {error}
          </div>
        )}

        {result && (
          <div className="bg-white border border-gray-200 rounded p-4 space-y-4">
            {/* Pass/Fail Badge */}
            <div className="flex items-center gap-3">
              <span
                className={`px-3 py-1 rounded text-sm font-medium ${
                  result.passed
                    ? 'bg-green-100 text-green-800'
                    : 'bg-red-100 text-red-800'
                }`}
              >
                {result.passed ? 'PASSED' : 'FAILED'}
              </span>
              <span className="text-sm text-gray-600">{result.result_type}</span>
            </div>

            {/* Details */}
            <dl className="grid grid-cols-2 gap-2 text-sm">
              <dt className="text-gray-500">Rule Triggered</dt>
              <dd>{result.triggered ? 'Yes' : 'No'}</dd>

              <dt className="text-gray-500">Expected to Trigger</dt>
              <dd>{result.expected_to_trigger ? 'Yes' : 'No'}</dd>

              <dt className="text-gray-500">Events Matched</dt>
              <dd>{result.events_matched} / {result.total_events}</dd>

              <dt className="text-gray-500">Execution Time</dt>
              <dd>{result.execution_time_ms.toFixed(2)} ms</dd>
            </dl>

            {/* Result Explanation */}
            {result.result_explanation && (
              <div className={`p-3 rounded text-sm ${
                result.passed 
                  ? 'bg-green-50 border border-green-200 text-green-800' 
                  : result.result_type === 'false_positive'
                    ? 'bg-yellow-50 border border-yellow-200 text-yellow-800'
                    : 'bg-red-50 border border-red-200 text-red-800'
              }`}>
                <div className="font-medium mb-1">Analysis</div>
                <div className="whitespace-pre-wrap">{result.result_explanation}</div>
              </div>
            )}

            {/* Sigma YAML */}
            {result.sigma_yaml && (
              <div>
                <div className="text-xs text-gray-500 mb-1">Converted Sigma YAML</div>
                <pre className="bg-gray-50 border border-gray-200 p-2 rounded text-xs overflow-x-auto max-h-48">
                  {result.sigma_yaml}
                </pre>
              </div>
            )}
          </div>
        )}

        {!result && !error && (
          <div className="bg-gray-50 border border-gray-200 text-gray-500 p-8 rounded text-sm text-center">
            Run a test to see results
          </div>
        )}
        
        {/* Comments Section */}
        {result && (
          <div className="mt-6">
            <button
              onClick={() => setShowComments(!showComments)}
              className="text-sm text-blue-600 hover:text-blue-700 flex items-center gap-1"
            >
              {showComments ? '▼' : '▶'} Add Comment/Feedback
            </button>
            
            {showComments && (
              <div className="mt-3 bg-gray-50 border border-gray-200 rounded p-4 space-y-3">
                <div className="text-sm font-medium text-gray-700">SOC Engineer Feedback</div>
                
                <div className="space-y-2">
                  <input
                    type="text"
                    placeholder="Rule ID (e.g., from your database)"
                    value={ruleId}
                    onChange={(e) => setRuleId(e.target.value)}
                    className="w-full px-3 py-1.5 text-sm border border-gray-300 rounded"
                  />
                  
                  <input
                    type="text"
                    placeholder="Your name"
                    value={commentAuthor}
                    onChange={(e) => setCommentAuthor(e.target.value)}
                    className="w-full px-3 py-1.5 text-sm border border-gray-300 rounded"
                  />
                  
                  <select
                    value={commentType}
                    onChange={(e) => setCommentType(e.target.value)}
                    className="w-full px-3 py-1.5 text-sm border border-gray-300 rounded"
                  >
                    <option value="false_positive">False Positive</option>
                    <option value="true_positive">True Positive</option>
                    <option value="observation">Observation</option>
                    <option value="tuning_note">Tuning Note</option>
                    <option value="bug_report">Bug Report</option>
                    <option value="other">Other</option>
                  </select>
                  
                  <textarea
                    placeholder="Describe the issue, observation, or feedback..."
                    value={commentText}
                    onChange={(e) => setCommentText(e.target.value)}
                    className="w-full px-3 py-2 text-sm border border-gray-300 rounded h-24"
                  />
                  
                  <button
                    onClick={async () => {
                      if (!ruleId || !commentAuthor || !commentText) {
                        alert('Please fill all fields');
                        return;
                      }
                      
                      setCommentLoading(true);
                      try {
                        const response = await fetch(`${API_BASE}/testing/comments`, {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          body: JSON.stringify({
                            rule_id: ruleId,
                            author: commentAuthor,
                            comment_type: commentType,
                            comment_text: commentText,
                          }),
                        });
                        
                        if (response.ok) {
                          setCommentText('');
                          alert('Comment added successfully!');
                          // Reload comments
                          loadComments(ruleId);
                        } else {
                          alert('Failed to add comment');
                        }
                      } catch (err) {
                        alert('Error adding comment');
                      } finally {
                        setCommentLoading(false);
                      }
                    }}
                    disabled={commentLoading}
                    className="bg-blue-600 text-white px-4 py-2 text-sm rounded hover:bg-blue-700 disabled:opacity-50"
                  >
                    {commentLoading ? 'Saving...' : 'Save Comment'}
                  </button>
                </div>
                
                {/* View Comments Button */}
                {ruleId && (
                  <button
                    onClick={() => loadComments(ruleId)}
                    className="text-sm text-gray-600 hover:text-gray-800"
                  >
                    View Existing Comments ({comments.length})
                  </button>
                )}
                
                {/* Display Comments */}
                {comments.length > 0 && (
                  <div className="mt-3 space-y-2 max-h-60 overflow-y-auto">
                    {comments.map((c: any) => (
                      <div key={c.id} className="bg-white border border-gray-200 rounded p-3 text-sm">
                        <div className="flex items-center justify-between mb-1">
                          <span className="font-medium text-gray-900">{c.author}</span>
                          <span className="text-xs text-gray-500">
                            {new Date(c.created_at).toLocaleString()}
                          </span>
                        </div>
                        <div className="text-xs text-blue-600 mb-1 capitalize">
                          {c.comment_type.replace('_', ' ')}
                        </div>
                        <div className="text-gray-700">{c.comment_text}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
  
  async function loadComments(ruleId: string) {
    try {
      const response = await fetch(`${API_BASE}/testing/comments/${ruleId}`);
      if (response.ok) {
        const data = await response.json();
        setComments(data.comments || []);
      }
    } catch (err) {
      console.error('Failed to load comments:', err);
    }
  }
}

// Single Rule Test - Test one rule against one dataset
interface SingleTestResult {
  rule_id: string;
  rule_title: string;
  dataset: string;
  dataset_name: string;
  triggered: boolean;
  expected_to_trigger: boolean;
  result_type: string;
  passed: boolean;
  events_matched: number;
  total_events: number;
  sigma_yaml: string | null;
  error: string | null;
  execution_time_ms: number;
}

interface RuleOption {
  id: string;
  title: string;
  source_format: string;
}

interface DatasetOption {
  id: string;
  path: string;
  platform: string;
  tactic: string;
}

function BatchTestTab() {
  // State for selections
  const [rules, setRules] = useState<RuleOption[]>([]);
  const [datasets, setDatasets] = useState<DatasetOption[]>([]);
  const [selectedRule, setSelectedRule] = useState<string>('');
  const [selectedDatasets, setSelectedDatasets] = useState<string[]>([]);
  
  // State for loading and results
  const [loadingRules, setLoadingRules] = useState(false);
  const [loadingDatasets, setLoadingDatasets] = useState(false);
  const [testing, setTesting] = useState(false);
  const [results, setResults] = useState<SingleTestResult[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState<string>('');

  // Load rules on mount
  useEffect(() => {
    loadRules();
    loadDatasets();
  }, []);

  const loadRules = async () => {
    setLoadingRules(true);
    try {
      const response = await fetch(`${API_BASE}/rules?limit=100`);
      if (response.ok) {
        const data = await response.json();
        // API returns array directly, not {rules: [...]}
        const rulesArray = Array.isArray(data) ? data : (data.rules || []);
        setRules(rulesArray.map((r: any) => ({
          id: r.id,
          title: r.title,
          source_format: r.source_format || 'unknown',
        })));
      }
    } catch (err) {
      console.error('Failed to load rules:', err);
    } finally {
      setLoadingRules(false);
    }
  };

  const loadDatasets = async () => {
    setLoadingDatasets(true);
    try {
      const response = await fetch(`${API_BASE}/testing/datasets?limit=200`);
      if (response.ok) {
        const data = await response.json();
        setDatasets(data.datasets || []);
      }
    } catch (err) {
      console.error('Failed to load datasets:', err);
    } finally {
      setLoadingDatasets(false);
    }
  };

  const toggleDataset = (path: string) => {
    setSelectedDatasets(prev => 
      prev.includes(path) 
        ? prev.filter(p => p !== path)
        : [...prev, path]
    );
  };

  const selectAllDatasets = () => {
    setSelectedDatasets(datasets.map(d => d.path));
  };

  const clearAllDatasets = () => {
    setSelectedDatasets([]);
  };

  const runTest = async () => {
    if (!selectedRule || selectedDatasets.length === 0) {
      setError('Please select a rule and at least one dataset');
      return;
    }

    setTesting(true);
    setError(null);
    setResults([]);
    setProgress('');

    const testResults: SingleTestResult[] = [];

    for (let i = 0; i < selectedDatasets.length; i++) {
      const datasetPath = selectedDatasets[i];
      setProgress(`Testing dataset ${i + 1} of ${selectedDatasets.length}...`);

      try {
        const url = new URL(`${window.location.origin}${API_BASE}/testing/run-single`);
        url.searchParams.append('rule_id', selectedRule);
        url.searchParams.append('dataset_path', datasetPath);

        const response = await fetch(url.toString(), { method: 'POST' });
        
        if (response.ok) {
          const data = await response.json();
          testResults.push(data);
        } else {
          const errData = await response.json();
          testResults.push({
            rule_id: selectedRule,
            rule_title: '',
            dataset: datasetPath,
            dataset_name: datasetPath.split('/').pop() || datasetPath,
            triggered: false,
            expected_to_trigger: true,
            result_type: 'error',
            passed: false,
            events_matched: 0,
            total_events: 0,
            sigma_yaml: null,
            error: errData.detail || 'Test failed',
            execution_time_ms: 0,
          });
        }
      } catch (err) {
        testResults.push({
          rule_id: selectedRule,
          rule_title: '',
          dataset: datasetPath,
          dataset_name: datasetPath.split('/').pop() || datasetPath,
          triggered: false,
          expected_to_trigger: true,
          result_type: 'error',
          passed: false,
          events_matched: 0,
          total_events: 0,
          sigma_yaml: null,
          error: err instanceof Error ? err.message : 'Test failed',
          execution_time_ms: 0,
        });
      }
    }

    setResults(testResults);
    setProgress('');
    setTesting(false);
  };

  // Aggregate metrics
  const metrics = {
    true_positives: results.filter(r => r.result_type === 'true_positive').length,
    false_positives: results.filter(r => r.result_type === 'false_positive').length,
    true_negatives: results.filter(r => r.result_type === 'true_negative').length,
    false_negatives: results.filter(r => r.result_type === 'false_negative').length,
    errors: results.filter(r => r.result_type === 'error').length,
    total: results.length,
    passed: results.filter(r => r.passed).length,
  };

  const getResultTypeColor = (type: string) => {
    switch (type) {
      case 'true_positive': return 'bg-green-100 text-green-800 border-green-200';
      case 'false_positive': return 'bg-red-100 text-red-800 border-red-200';
      case 'true_negative': return 'bg-blue-100 text-blue-800 border-blue-200';
      case 'false_negative': return 'bg-orange-100 text-orange-800 border-orange-200';
      default: return 'bg-gray-100 text-gray-800 border-gray-200';
    }
  };

  const getResultTypeLabel = (type: string) => {
    switch (type) {
      case 'true_positive': return 'True Positive';
      case 'false_positive': return 'False Positive';
      case 'true_negative': return 'True Negative';
      case 'false_negative': return 'False Negative';
      default: return type;
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div>
        <h2 className="text-lg font-semibold text-gray-900">Test Rule Against Datasets</h2>
        <p className="text-sm text-gray-500">
          Select a rule and one or more datasets to test detection effectiveness
        </p>
      </div>

      {/* Selection Panel */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        {/* Rule Selection */}
        <div className="mb-6">
          <label className="block text-sm font-medium text-gray-700 mb-2">
            Select Rule {loadingRules && <span className="text-gray-400">(loading...)</span>}
          </label>
          <select
            value={selectedRule}
            onChange={(e) => setSelectedRule(e.target.value)}
            disabled={loadingRules || testing}
            className="w-full border border-gray-300 rounded-lg px-3 py-2 text-sm focus:ring-2 focus:ring-blue-500 focus:border-blue-500"
          >
            <option value="">-- Select a rule --</option>
            {rules.map((rule) => (
              <option key={rule.id} value={rule.id}>
                [{rule.source_format}] {rule.title}
              </option>
            ))}
          </select>
          <div className="text-xs text-gray-400 mt-1">{rules.length} rules available</div>
        </div>

        {/* Dataset Selection - Multi-select with checkboxes */}
        <div>
          <div className="flex items-center justify-between mb-2">
            <label className="block text-sm font-medium text-gray-700">
              Select Datasets {loadingDatasets && <span className="text-gray-400">(loading...)</span>}
            </label>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={selectAllDatasets}
                disabled={testing}
                className="text-xs text-blue-600 hover:text-blue-800 disabled:opacity-50"
              >
                Select All
              </button>
              <span className="text-gray-300">|</span>
              <button
                type="button"
                onClick={clearAllDatasets}
                disabled={testing}
                className="text-xs text-blue-600 hover:text-blue-800 disabled:opacity-50"
              >
                Clear All
              </button>
            </div>
          </div>
          <div className="border border-gray-300 rounded-lg max-h-48 overflow-y-auto">
            {datasets.map((ds) => (
              <label
                key={ds.path}
                className="flex items-center gap-2 px-3 py-2 hover:bg-gray-50 cursor-pointer border-b border-gray-100 last:border-b-0"
              >
                <input
                  type="checkbox"
                  checked={selectedDatasets.includes(ds.path)}
                  onChange={() => toggleDataset(ds.path)}
                  disabled={testing}
                  className="rounded border-gray-300 text-blue-600 focus:ring-blue-500"
                />
                <span className="text-sm">
                  <span className="text-gray-500">[{ds.platform}/{ds.tactic}]</span> {ds.id}
                </span>
              </label>
            ))}
          </div>
          <div className="text-xs text-gray-400 mt-1">
            {selectedDatasets.length} of {datasets.length} datasets selected
          </div>
        </div>

        {/* Run Button */}
        <div className="mt-6 flex justify-center">
          <button
            onClick={runTest}
            disabled={testing || !selectedRule || selectedDatasets.length === 0}
            className="bg-blue-600 text-white px-8 py-3 rounded-lg text-sm font-medium hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {testing ? progress || 'Running Tests...' : `Run Test (${selectedDatasets.length} datasets)`}
          </button>
        </div>
      </div>

      {/* Error */}
      {error && (
        <div className="bg-red-50 border border-red-200 text-red-700 p-4 rounded-lg text-sm">
          {error}
        </div>
      )}

      {/* Results */}
      {results.length > 0 && (
        <>
          {/* Summary Metrics */}
          <div className="bg-white border border-gray-200 rounded-lg p-6">
            <h3 className="font-semibold text-gray-900 mb-4">Summary ({metrics.total} datasets tested)</h3>
            <div className="grid grid-cols-5 gap-4">
              <div className="text-center p-4 bg-green-50 rounded-lg">
                <div className="text-3xl font-bold text-green-600">{metrics.true_positives}</div>
                <div className="text-sm text-green-700">True Positives</div>
              </div>
              <div className="text-center p-4 bg-red-50 rounded-lg">
                <div className="text-3xl font-bold text-red-600">{metrics.false_positives}</div>
                <div className="text-sm text-red-700">False Positives</div>
              </div>
              <div className="text-center p-4 bg-blue-50 rounded-lg">
                <div className="text-3xl font-bold text-blue-600">{metrics.true_negatives}</div>
                <div className="text-sm text-blue-700">True Negatives</div>
              </div>
              <div className="text-center p-4 bg-orange-50 rounded-lg">
                <div className="text-3xl font-bold text-orange-600">{metrics.false_negatives}</div>
                <div className="text-sm text-orange-700">False Negatives</div>
              </div>
              <div className="text-center p-4 bg-gray-50 rounded-lg">
                <div className="text-3xl font-bold text-gray-600">{metrics.passed}/{metrics.total}</div>
                <div className="text-sm text-gray-700">Tests Passed</div>
              </div>
            </div>
          </div>

          {/* Per-Dataset Results Table */}
          <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
            <div className="p-4 border-b border-gray-200">
              <h3 className="font-semibold text-gray-900">Per-Dataset Results</h3>
            </div>
            <div className="max-h-96 overflow-y-auto">
              <table className="w-full text-sm">
                <thead className="bg-gray-50 sticky top-0">
                  <tr>
                    <th className="text-left px-4 py-2">Dataset</th>
                    <th className="text-center px-2 py-2">Triggered</th>
                    <th className="text-center px-2 py-2">Events Matched</th>
                    <th className="text-center px-2 py-2">Result</th>
                    <th className="text-center px-2 py-2">Time</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map((r, idx) => (
                    <tr key={idx} className="border-t border-gray-100 hover:bg-gray-50">
                      <td className="px-4 py-2">
                        <div className="font-medium truncate max-w-xs" title={r.dataset}>
                          {r.dataset_name}
                        </div>
                      </td>
                      <td className="text-center px-2 py-2">
                        {r.triggered ? '✅' : '❌'}
                      </td>
                      <td className="text-center px-2 py-2">
                        {r.events_matched} / {r.total_events}
                      </td>
                      <td className="text-center px-2 py-2">
                        <span className={`px-2 py-1 rounded text-xs font-medium ${getResultTypeColor(r.result_type)}`}>
                          {getResultTypeLabel(r.result_type)}
                        </span>
                      </td>
                      <td className="text-center px-2 py-2 text-gray-500">
                        {r.execution_time_ms.toFixed(0)}ms
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* Initial State */}
      {results.length === 0 && !testing && !error && (
        <div className="bg-gray-50 border border-gray-200 rounded-lg p-12 text-center">
          <div className="text-gray-400 text-4xl mb-4">🎯</div>
          <h3 className="text-lg font-medium text-gray-700 mb-2">Select a Rule and Datasets</h3>
          <p className="text-sm text-gray-500">
            Choose a detection rule and one or more datasets to test if the rule triggers correctly.
          </p>
        </div>
      )}
    </div>
  );
}

// Datasets Tab
function DatasetsTab() {
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [platforms, setPlatforms] = useState<string[]>([]);
  const [tactics, setTactics] = useState<string[]>([]);
  const [selectedPlatform, setSelectedPlatform] = useState('');
  const [selectedTactic, setSelectedTactic] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedDataset, setSelectedDataset] = useState<string | null>(null);
  const [events, setEvents] = useState<Record<string, unknown>[] | null>(null);
  const [loadingEvents, setLoadingEvents] = useState(false);

  useEffect(() => {
    loadDatasets();
  }, [selectedPlatform, selectedTactic]);

  const loadDatasets = async () => {
    setLoading(true);
    try {
      const data = await getDatasets({
        platform: selectedPlatform || undefined,
        tactic: selectedTactic || undefined,
        limit: 100,
      });
      setDatasets(data.datasets);
      setPlatforms(data.platforms);
      setTactics(data.tactics);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load datasets');
    } finally {
      setLoading(false);
    }
  };

  const loadEvents = async (datasetId: string) => {
    setSelectedDataset(datasetId);
    setLoadingEvents(true);
    try {
      const data = await getDatasetEvents(datasetId, 10);
      setEvents(data.events);
    } catch (err) {
      console.error('Failed to load events:', err);
      setEvents(null);
    } finally {
      setLoadingEvents(false);
    }
  };

  return (
    <div>
      {/* Filters */}
      <div className="flex gap-4 mb-4">
        <select
          value={selectedPlatform}
          onChange={(e) => setSelectedPlatform(e.target.value)}
          className="border border-gray-300 rounded px-3 py-1.5 text-sm"
        >
          <option value="">All Platforms</option>
          {platforms.map((p) => (
            <option key={p} value={p}>{p}</option>
          ))}
        </select>

        <select
          value={selectedTactic}
          onChange={(e) => setSelectedTactic(e.target.value)}
          className="border border-gray-300 rounded px-3 py-1.5 text-sm"
        >
          <option value="">All Tactics</option>
          {tactics.map((t) => (
            <option key={t} value={t}>{t}</option>
          ))}
        </select>
      </div>

      {error && <div className="text-red-600 mb-4">{error}</div>}

      <div className="grid grid-cols-2 gap-6">
        {/* Datasets List */}
        <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
          <div className="bg-gray-50 border-b border-gray-200 px-4 py-2 text-sm font-medium">
            Datasets ({datasets.length})
          </div>
          <div className="max-h-96 overflow-y-auto">
            {loading ? (
              <div className="p-4 text-gray-500">Loading...</div>
            ) : datasets.length === 0 ? (
              <div className="p-4 text-gray-500">No datasets found</div>
            ) : (
              datasets.map((ds) => (
                <div
                  key={ds.id}
                  onClick={() => loadEvents(ds.id)}
                  className={`px-4 py-2 border-b border-gray-100 cursor-pointer hover:bg-gray-50 ${
                    selectedDataset === ds.id ? 'bg-blue-50' : ''
                  }`}
                >
                  <div className="text-sm font-medium truncate">{ds.id}</div>
                  <div className="text-xs text-gray-500">
                    {ds.platform} / {ds.tactic} / {formatBytes(ds.size_bytes)}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Events Preview */}
        <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
          <div className="bg-gray-50 border-b border-gray-200 px-4 py-2 text-sm font-medium">
            Events Preview
          </div>
          <div className="p-4 max-h-96 overflow-auto">
            {loadingEvents ? (
              <div className="text-gray-500">Loading events...</div>
            ) : events ? (
              <pre className="text-xs">{JSON.stringify(events, null, 2)}</pre>
            ) : (
              <div className="text-gray-500">Select a dataset to preview events</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

// Coverage Tab
function CoverageTab() {
  const [coverage, setCoverage] = useState<CoverageInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getCoverage()
      .then(setCoverage)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <div className="text-gray-500">Loading...</div>;
  if (error) return <div className="text-red-600">{error}</div>;
  if (!coverage) return null;

  return (
    <div className="grid grid-cols-2 gap-6">
      {/* Rules Info */}
      <div className="bg-white border border-gray-200 rounded-lg p-4">
        <h3 className="text-sm font-semibold text-gray-900 mb-4">Rules</h3>
        <div className="text-3xl font-bold text-gray-900 mb-4">{coverage.total_rules}</div>
        
        <h4 className="text-xs text-gray-500 mb-2">By Format</h4>
        <div className="space-y-2">
          {Object.entries(coverage.format_distribution).map(([format, count]) => (
            <div key={format} className="flex justify-between text-sm">
              <span className="capitalize">{format}</span>
              <span className="font-medium">{count}</span>
            </div>
          ))}
        </div>

        <div className="mt-4 pt-4 border-t border-gray-200">
          <div className="flex items-center gap-2 text-sm">
            <span className={`w-2 h-2 rounded-full ${coverage.llm_configured ? 'bg-green-500' : 'bg-red-500'}`} />
            LLM {coverage.llm_configured ? 'Configured' : 'Not Configured'}
          </div>
        </div>
      </div>

      {/* Dataset Info */}
      <div className="bg-white border border-gray-200 rounded-lg p-4">
        <h3 className="text-sm font-semibold text-gray-900 mb-4">Datasets</h3>
        
        <div className="flex items-center gap-2 mb-4">
          <span className={`w-2 h-2 rounded-full ${coverage.dataset.exists ? 'bg-green-500' : 'bg-red-500'}`} />
          <span className="text-sm">
            {coverage.dataset.exists ? 'Available' : 'Not Found'}
          </span>
        </div>

        <div className="text-xs text-gray-500 mb-4 break-all">{coverage.dataset.path}</div>

        <div className="grid grid-cols-2 gap-4">
          <div className="bg-gray-50 p-3 rounded">
            <div className="text-2xl font-bold">{coverage.dataset.atomic_json_files}</div>
            <div className="text-xs text-gray-500">Atomic JSON Files</div>
          </div>
          <div className="bg-gray-50 p-3 rounded">
            <div className="text-2xl font-bold">{coverage.dataset.compound_json_files}</div>
            <div className="text-xs text-gray-500">Compound JSON Files</div>
          </div>
        </div>
      </div>
    </div>
  );
}

// Helpers
function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

// Sample Sigma rule in YAML format
const SAMPLE_SIGMA_RULE = `title: Masquerading as Linux Crond Process
id: 9d4548fa-bba0-4e88-bd66-5d5bf516cda0
status: test
description: |
  Masquerading occurs when the name or location of an executable is manipulated
  for the sake of evading defenses and observation.
author: Timur Zinniatullin, oscd.community
logsource:
  product: linux
  service: auditd
detection:
  selection:
    type: 'execve'
    a0: 'cp'
    a1: '/bin/sh'
    a2|endswith: '/crond'
  condition: selection
level: medium`;

// Sample events for testing the Sigma rule
const SAMPLE_EVENTS = JSON.stringify([
  {
    "type": "execve",
    "a0": "cp",
    "a1": "/bin/sh",
    "a2": "/usr/sbin/crond",
    "pid": 1234,
    "timestamp": "2024-01-15T10:30:00Z"
  },
  {
    "type": "execve",
    "a0": "ls",
    "a1": "-la",
    "pid": 1235,
    "timestamp": "2024-01-15T10:31:00Z"
  }
], null, 2);
