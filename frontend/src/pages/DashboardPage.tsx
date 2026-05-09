import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

const API_BASE = '/api/v1';
const NAVIGATOR_URL = 'https://mitre-attack.github.io/attack-navigator/';

// Display name mapping for formats
const formatDisplayNames: Record<string, string> = {
  sigma: 'Splunk',
};
const getFormatDisplayName = (format: string) => formatDisplayNames[format] || format;

interface Summary {
  total_rules: number;
  by_format: Record<string, number>;
  by_severity: Record<string, number>;
  mitre_coverage: {
    techniques_covered: number;
    top_tactics: Record<string, number>;
  };
}

interface Coverage {
  tactics: Record<string, number>;
  techniques: Record<string, number>;
  summary: {
    total_techniques_covered: number;
    total_rules: number;
  };
}

interface Distribution {
  by_format: Record<string, number>;
  by_severity: Record<string, number>;
  total_rules: number;
}

interface Filters {
  source_formats: string[];
  severities: string[];
  query_languages: string[];
  statuses: string[];
  tags: string[];
  authors: string[];
  mitre_tactics: Record<string, number>;
  mitre_techniques: Record<string, { id: string; name?: string; count: number }>;
}

export default function DashboardPage() {
  // Analytics data
  const [summary, setSummary] = useState<Summary | null>(null);
  const [coverage, setCoverage] = useState<Coverage | null>(null);
  const [distribution, setDistribution] = useState<Distribution | null>(null);
  
  // Search data
  const [filters, setFilters] = useState<Filters | null>(null);
  const [tactics, setTactics] = useState<Record<string, number> | null>(null);
  const [tags, setTags] = useState<string[]>([]);
  
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Technique modal state
  const [selectedTechnique, setSelectedTechnique] = useState<string | null>(null);
  const [techniqueRules, setTechniqueRules] = useState<any[]>([]);
  const [techniqueLoading, setTechniqueLoading] = useState(false);

  useEffect(() => {
    async function loadData() {
      setLoading(true);
      try {
        const [summaryRes, coverageRes, distributionRes, filtersRes, tacticsRes, tagsRes] = await Promise.all([
          fetch(`${API_BASE}/analytics/summary`),
          fetch(`${API_BASE}/analytics/coverage`),
          fetch(`${API_BASE}/analytics/distribution`),
          fetch(`${API_BASE}/search/filters`),
          fetch(`${API_BASE}/search/tactics`),
          fetch(`${API_BASE}/search/tags`),
        ]);

        if (summaryRes.ok) setSummary(await summaryRes.json());
        if (coverageRes.ok) setCoverage(await coverageRes.json());
        if (distributionRes.ok) setDistribution(await distributionRes.json());
        if (filtersRes.ok) setFilters(await filtersRes.json());
        if (tacticsRes.ok) setTactics(await tacticsRes.json());
        if (tagsRes.ok) {
          const tagsData = await tagsRes.json();
          setTags(tagsData.tags || []);
        }
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load data');
      } finally {
        setLoading(false);
      }
    }
    loadData();
  }, []);

  if (loading) {
    return <div className="text-gray-500">Loading...</div>;
  }

  if (error) {
    return <div className="text-red-600">Error: {error}</div>;
  }

  const severityColors: Record<string, string> = {
    critical: 'bg-red-500',
    high: 'bg-orange-500',
    medium: 'bg-yellow-500',
    low: 'bg-blue-500',
    informational: 'bg-gray-400',
  };

  const formatColors: Record<string, string> = {
    sigma: 'bg-purple-500',
    sentinel: 'bg-blue-500',
    elastic: 'bg-green-500',
  };

  // Fetch rules for a specific technique when clicked
  const handleTechniqueClick = async (technique: string) => {
    setSelectedTechnique(technique);
    setTechniqueLoading(true);
    setTechniqueRules([]);
    
    try {
      const res = await fetch(`${API_BASE}/rules?mitre_technique=${technique}&limit=50`);
      if (res.ok) {
        const data = await res.json();
        setTechniqueRules(data.items || data || []);
      }
    } catch (err) {
      console.error('Failed to load rules for technique:', err);
    } finally {
      setTechniqueLoading(false);
    }
  };

  return (
    <div className="space-y-8">
      <h1 className="text-2xl font-bold text-gray-900">Dashboard</h1>

      {/* === ANALYTICS SECTION === */}
      <section>
        <h2 className="text-xl font-semibold text-gray-900 mb-4">Analytics</h2>
        
        {/* Summary Cards */}
        <div className="grid grid-cols-4 gap-4 mb-6">
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-3xl font-bold text-blue-600">
              {summary?.total_rules || 0}
            </div>
            <div className="text-sm text-gray-600">Total Rules</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-3xl font-bold text-green-600">
              {coverage?.summary.total_techniques_covered || 0}
            </div>
            <div className="text-sm text-gray-600">Techniques Covered</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-3xl font-bold text-purple-600">
              {Object.keys(coverage?.tactics || {}).length}
            </div>
            <div className="text-sm text-gray-600">Tactics Covered</div>
          </div>
          <div className="bg-white border border-gray-200 rounded-lg p-4">
            <div className="text-3xl font-bold text-orange-600">
              {Object.keys(distribution?.by_format || {}).length}
            </div>
            <div className="text-sm text-gray-600">Rule Formats</div>
          </div>
        </div>

        {/* Distribution Charts */}
        <div className="grid grid-cols-2 gap-6">
          {/* By Format */}
          <div className="bg-white border border-gray-200 rounded-lg p-6">
            <h3 className="font-medium text-gray-900 mb-4">Rules by Format</h3>
            <div className="space-y-3">
              {Object.entries(distribution?.by_format || {}).map(([format, count]) => {
                const total = distribution?.total_rules || 1;
                const percentage = ((count / total) * 100).toFixed(1);
                return (
                  <div key={format}>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="capitalize">{getFormatDisplayName(format)}</span>
                      <span className="text-gray-500">{count} ({percentage}%)</span>
                    </div>
                    <div className="h-2 bg-gray-200 rounded">
                      <div
                        className={`h-2 rounded ${formatColors[format] || 'bg-gray-500'}`}
                        style={{ width: `${percentage}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* By Severity */}
          <div className="bg-white border border-gray-200 rounded-lg p-6">
            <h3 className="font-medium text-gray-900 mb-4">Rules by Severity</h3>
            <div className="space-y-3">
              {['critical', 'high', 'medium', 'low', 'informational'].map(severity => {
                const count = distribution?.by_severity[severity] || 0;
                const total = distribution?.total_rules || 1;
                const percentage = ((count / total) * 100).toFixed(1);
                return (
                  <div key={severity}>
                    <div className="flex justify-between text-sm mb-1">
                      <span className="capitalize">{severity}</span>
                      <span className="text-gray-500">{count} ({percentage}%)</span>
                    </div>
                    <div className="h-2 bg-gray-200 rounded">
                      <div
                        className={`h-2 rounded ${severityColors[severity]}`}
                        style={{ width: `${percentage}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      {/* === SEARCH & DISCOVERY SECTION === */}
      <section>
        <h2 className="text-xl font-semibold text-gray-900 mb-4">Search & Discovery</h2>
        
        <div className="grid grid-cols-2 gap-6">
          {/* MITRE Tactics */}
          <div className="bg-white border border-gray-200 rounded-lg p-6">
            <h3 className="font-medium text-gray-900 mb-4">
              MITRE ATT&CK Tactics ({Object.keys(tactics || {}).length})
            </h3>
            <div className="grid grid-cols-1 gap-2 max-h-64 overflow-y-auto">
              {Object.entries(tactics || {})
                .sort((a, b) => b[1] - a[1])
                .map(([tactic, count]) => (
                  <div key={tactic} className="flex items-center justify-between p-2 bg-gray-50 rounded">
                    <span className="text-sm">{tactic}</span>
                    <span className="px-2 py-1 bg-blue-100 text-blue-700 text-xs rounded">
                      {count} rules
                    </span>
                  </div>
                ))}
            </div>
          </div>

          {/* Available Filters */}
          <div className="bg-white border border-gray-200 rounded-lg p-6">
            <h3 className="font-medium text-gray-900 mb-4">Available Filters</h3>
            <div className="space-y-4">
              <div>
                <h4 className="text-sm font-medium text-gray-700 mb-2">Formats</h4>
                <div className="flex flex-wrap gap-2">
                  {filters?.source_formats.map(f => (
                    <span key={f} className="px-2 py-1 bg-purple-100 text-purple-700 text-xs rounded">
                      {f}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <h4 className="text-sm font-medium text-gray-700 mb-2">Severities</h4>
                <div className="flex flex-wrap gap-2">
                  {filters?.severities.map(s => (
                    <span key={s} className="px-2 py-1 bg-orange-100 text-orange-700 text-xs rounded capitalize">
                      {s}
                    </span>
                  ))}
                </div>
              </div>
              <div>
                <h4 className="text-sm font-medium text-gray-700 mb-2">Tags ({tags.length})</h4>
                <div className="flex flex-wrap gap-2 max-h-24 overflow-y-auto">
                  {tags.slice(0, 10).map(tag => (
                    <span key={tag} className="px-2 py-1 bg-green-100 text-green-700 text-xs rounded">
                      {tag}
                    </span>
                  ))}
                  {tags.length > 10 && (
                    <span className="px-2 py-1 bg-gray-100 text-gray-600 text-xs rounded">
                      +{tags.length - 10} more
                    </span>
                  )}
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* === ATT&CK NAVIGATOR SECTION === */}
      <section>
        <div className="bg-white border border-gray-200 rounded-lg p-6">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-xl font-semibold text-gray-900">
                MITRE ATT&CK Navigator
              </h2>
              <p className="text-sm text-gray-600 mt-1">
                Visualize your detection coverage on the ATT&CK matrix
              </p>
            </div>
            <div className="flex gap-2">
              <a
                href={`${API_BASE}/analytics/navigator-layer`}
                download="attack_coverage_layer.json"
                className="px-4 py-2 bg-blue-600 text-white rounded hover:bg-blue-700 text-sm"
              >
                Download Layer JSON
              </a>
              <a
                href={NAVIGATOR_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="px-4 py-2 bg-gray-600 text-white rounded hover:bg-gray-700 text-sm"
              >
                Open Navigator
              </a>
            </div>
          </div>
          
          <div className="bg-blue-50 border border-blue-200 rounded-lg p-4 mb-4">
            <h3 className="font-medium text-blue-800 mb-2">How to use:</h3>
            <ol className="list-decimal list-inside text-sm text-blue-700 space-y-1">
              <li>Click "Download Layer JSON" to get your coverage data</li>
              <li>Click "Open Navigator" to open the ATT&CK Navigator tool</li>
              <li>In Navigator, click "Open Existing Layer" → "Upload from Local"</li>
              <li>Select the downloaded JSON file to visualize your coverage</li>
            </ol>
          </div>

          {/* Inline Heatmap Preview */}
          <div>
            <h3 className="text-sm font-medium text-gray-700 mb-3">Coverage Heatmap Preview</h3>
            <div className="grid grid-cols-7 gap-1">
              {Object.entries(coverage?.techniques || {})
                .sort((a, b) => b[1] - a[1])
                .slice(0, 21)
                .map(([technique, count]) => {
                  const maxCount = Math.max(...Object.values(coverage?.techniques || { _: 1 }));
                  const intensity = Math.min((count / maxCount) * 100, 100);
                  const bgColor = intensity > 66 ? 'bg-red-500' : intensity > 33 ? 'bg-red-300' : 'bg-red-100';
                  return (
                    <div
                      key={technique}
                      className={`${bgColor} p-2 rounded text-center cursor-pointer hover:ring-2 hover:ring-blue-400 transition-all`}
                      title={`${technique}: ${count} rules - Click to view`}
                      onClick={() => handleTechniqueClick(technique)}
                    >
                      <div className="text-xs font-mono truncate">{technique}</div>
                      <div className="text-xs text-gray-700">{count}</div>
                    </div>
                  );
                })}
            </div>
            <p className="text-xs text-gray-500 mt-2">
              Showing top 21 techniques. Click on a technique to view associated rules.
            </p>
          </div>
        </div>
      </section>

      {/* Technique Rules Modal */}
      {selectedTechnique && (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
          <div className="bg-white rounded-lg shadow-xl max-w-2xl w-full mx-4 max-h-[80vh] flex flex-col">
            <div className="p-4 border-b flex items-center justify-between">
              <div>
                <h3 className="text-lg font-semibold text-gray-900">{selectedTechnique}</h3>
                <p className="text-sm text-gray-600">{techniqueRules.length} rules associated with this technique</p>
              </div>
              <button
                onClick={() => setSelectedTechnique(null)}
                className="text-gray-400 hover:text-gray-600 text-2xl leading-none"
              >
                &times;
              </button>
            </div>
            <div className="p-4 overflow-y-auto flex-1">
              {techniqueLoading ? (
                <div className="text-center py-8 text-gray-500">Loading rules...</div>
              ) : techniqueRules.length === 0 ? (
                <div className="text-center py-8 text-gray-500">No rules found</div>
              ) : (
                <div className="space-y-3">
                  {techniqueRules.map((rule: any) => (
                    <Link
                      key={rule.id}
                      to={`/rules/${rule.id}`}
                      className="block p-3 border rounded hover:bg-gray-50 transition-colors"
                      onClick={() => setSelectedTechnique(null)}
                    >
                      <div className="flex items-start justify-between">
                        <div className="flex-1 min-w-0">
                          <h4 className="font-medium text-gray-900 truncate">{rule.title}</h4>
                          <p className="text-sm text-gray-500 mt-1 line-clamp-2">{rule.description}</p>
                        </div>
                        <div className="flex flex-col items-end gap-1 ml-4">
                          <span className={`text-xs px-2 py-0.5 rounded ${
                            rule.severity === 'critical' ? 'bg-red-100 text-red-700' :
                            rule.severity === 'high' ? 'bg-orange-100 text-orange-700' :
                            rule.severity === 'medium' ? 'bg-yellow-100 text-yellow-700' :
                            'bg-gray-100 text-gray-700'
                          }`}>
                            {rule.severity}
                          </span>
                          <span className="text-xs text-gray-400">{rule.source_format}</span>
                        </div>
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </div>
            <div className="p-4 border-t bg-gray-50">
              <Link
                to={`/rules?technique=${selectedTechnique}`}
                className="text-blue-600 hover:text-blue-800 text-sm"
                onClick={() => setSelectedTechnique(null)}
              >
                View all rules with {selectedTechnique} →
              </Link>
            </div>
          </div>
        </div>
      )}

      {/* Quick Links */}
      <div className="flex gap-4">
        <Link
          to="/rules"
          className="bg-blue-600 text-white px-4 py-2 rounded text-sm hover:bg-blue-700"
        >
          Browse Rules
        </Link>
        <Link
          to="/testing"
          className="bg-gray-600 text-white px-4 py-2 rounded text-sm hover:bg-gray-700"
        >
          Test Rules
        </Link>
        <Link
          to="/ingestion"
          className="bg-green-600 text-white px-4 py-2 rounded text-sm hover:bg-green-700"
        >
          Upload Rules
        </Link>
        <Link
          to="/conversion"
          className="bg-purple-600 text-white px-4 py-2 rounded text-sm hover:bg-purple-700"
        >
          Convert Rules
        </Link>
      </div>
    </div>
  );
}
