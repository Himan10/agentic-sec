import { useEffect, useState } from 'react';

const API_BASE = '/api/v1';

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

export default function SearchPage() {
  const [filters, setFilters] = useState<Filters | null>(null);
  const [tactics, setTactics] = useState<Record<string, number> | null>(null);
  const [techniques, setTechniques] = useState<Record<string, { id: string; name?: string; count: number }> | null>(null);
  const [tags, setTags] = useState<string[]>([]);
  const [authors, setAuthors] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<'filters' | 'tactics' | 'techniques' | 'tags' | 'authors'>('filters');

  useEffect(() => {
    loadData();
  }, []);

  const loadData = async () => {
    setLoading(true);
    setError(null);

    try {
      const [filtersRes, tacticsRes, techniquesRes, tagsRes, authorsRes] = await Promise.all([
        fetch(`${API_BASE}/search/filters`),
        fetch(`${API_BASE}/search/tactics`),
        fetch(`${API_BASE}/search/techniques`),
        fetch(`${API_BASE}/search/tags`),
        fetch(`${API_BASE}/search/authors`),
      ]);

      if (!filtersRes.ok) throw new Error('Failed to load filters');

      setFilters(await filtersRes.json());
      setTactics(await tacticsRes.json());
      setTechniques(await techniquesRes.json());
      const tagsData = await tagsRes.json();
      setTags(tagsData.tags || []);
      const authorsData = await authorsRes.json();
      setAuthors(authorsData.authors || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load data');
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="text-gray-500">Loading search data...</div>
      </div>
    );
  }

  if (error) {
    return (
      <div className="p-4 bg-red-50 border border-red-200 rounded text-red-700">
        {error}
      </div>
    );
  }

  const tabs = [
    { id: 'filters', label: 'All Filters' },
    { id: 'tactics', label: 'MITRE Tactics' },
    { id: 'techniques', label: 'MITRE Techniques' },
    { id: 'tags', label: 'Tags' },
    { id: 'authors', label: 'Authors' },
  ] as const;

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold text-gray-900">Search & Discovery</h1>
      <p className="text-gray-600">
        Explore available filter values, MITRE mappings, and metadata for building search queries.
      </p>

      {/* Tabs */}
      <div className="border-b border-gray-200">
        <div className="flex gap-4">
          {tabs.map(tab => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={`py-2 px-1 border-b-2 text-sm font-medium ${
                activeTab === tab.id
                  ? 'border-blue-500 text-blue-600'
                  : 'border-transparent text-gray-500 hover:text-gray-700'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Tab Content */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        {activeTab === 'filters' && filters && (
          <div className="space-y-6">
            <div>
              <h3 className="font-medium text-gray-900 mb-2">Source Formats</h3>
              <div className="flex flex-wrap gap-2">
                {filters.source_formats.map(f => (
                  <span key={f} className="px-3 py-1 bg-purple-100 text-purple-700 text-sm rounded">
                    {f}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <h3 className="font-medium text-gray-900 mb-2">Severities</h3>
              <div className="flex flex-wrap gap-2">
                {filters.severities.map(s => (
                  <span key={s} className="px-3 py-1 bg-orange-100 text-orange-700 text-sm rounded capitalize">
                    {s}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <h3 className="font-medium text-gray-900 mb-2">Query Languages</h3>
              <div className="flex flex-wrap gap-2">
                {filters.query_languages.map(q => (
                  <span key={q} className="px-3 py-1 bg-blue-100 text-blue-700 text-sm rounded uppercase">
                    {q}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <h3 className="font-medium text-gray-900 mb-2">Statuses</h3>
              <div className="flex flex-wrap gap-2">
                {filters.statuses.map(s => (
                  <span key={s} className="px-3 py-1 bg-gray-100 text-gray-700 text-sm rounded capitalize">
                    {s}
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}

        {activeTab === 'tactics' && tactics && (
          <div>
            <h3 className="font-medium text-gray-900 mb-4">
              MITRE ATT&CK Tactics ({Object.keys(tactics).length})
            </h3>
            <div className="grid grid-cols-2 gap-3">
              {Object.entries(tactics)
                .sort((a, b) => b[1] - a[1])
                .map(([tactic, count]) => (
                  <div key={tactic} className="flex items-center justify-between p-3 bg-gray-50 rounded">
                    <span className="text-sm">{tactic}</span>
                    <span className="px-2 py-1 bg-blue-100 text-blue-700 text-xs rounded">
                      {count} rules
                    </span>
                  </div>
                ))}
            </div>
          </div>
        )}

        {activeTab === 'techniques' && techniques && (
          <div>
            <h3 className="font-medium text-gray-900 mb-4">
              MITRE ATT&CK Techniques ({Object.keys(techniques).length})
            </h3>
            <div className="overflow-x-auto max-h-96">
              <table className="w-full text-sm">
                <thead className="sticky top-0 bg-white">
                  <tr className="border-b">
                    <th className="text-left py-2 px-3">ID</th>
                    <th className="text-left py-2 px-3">Name</th>
                    <th className="text-right py-2 px-3">Rules</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(techniques)
                    .sort((a, b) => b[1].count - a[1].count)
                    .map(([id, tech]) => (
                      <tr key={id} className="border-b border-gray-100">
                        <td className="py-2 px-3 font-mono">{tech.id}</td>
                        <td className="py-2 px-3">{tech.name || '-'}</td>
                        <td className="py-2 px-3 text-right">{tech.count}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === 'tags' && (
          <div>
            <h3 className="font-medium text-gray-900 mb-4">Tags ({tags.length})</h3>
            <div className="flex flex-wrap gap-2 max-h-96 overflow-y-auto">
              {tags.map(tag => (
                <span key={tag} className="px-3 py-1 bg-green-100 text-green-700 text-sm rounded">
                  {tag}
                </span>
              ))}
              {tags.length === 0 && (
                <span className="text-gray-500">No tags found</span>
              )}
            </div>
          </div>
        )}

        {activeTab === 'authors' && (
          <div>
            <h3 className="font-medium text-gray-900 mb-4">Authors ({authors.length})</h3>
            <div className="grid grid-cols-2 gap-2 max-h-96 overflow-y-auto">
              {authors.map(author => (
                <div key={author} className="p-2 bg-gray-50 rounded text-sm">
                  {author}
                </div>
              ))}
              {authors.length === 0 && (
                <span className="text-gray-500">No authors found</span>
              )}
            </div>
          </div>
        )}
      </div>

      {/* API Reference */}
      <div className="bg-white border border-gray-200 rounded-lg p-6">
        <h2 className="text-lg font-semibold text-gray-900 mb-4">API Reference</h2>
        <div className="space-y-3 text-sm">
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">GET /api/v1/search/filters</code>
            <p className="text-gray-600 mt-1">Get all available filter values</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">GET /api/v1/search/tactics</code>
            <p className="text-gray-600 mt-1">Get MITRE tactics with rule counts</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">GET /api/v1/search/techniques</code>
            <p className="text-gray-600 mt-1">Get MITRE techniques with rule counts</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">GET /api/v1/search/tags</code>
            <p className="text-gray-600 mt-1">Get all unique tags</p>
          </div>
          <div>
            <code className="bg-gray-100 px-2 py-1 rounded">GET /api/v1/search/authors</code>
            <p className="text-gray-600 mt-1">Get all rule authors</p>
          </div>
        </div>
      </div>
    </div>
  );
}
