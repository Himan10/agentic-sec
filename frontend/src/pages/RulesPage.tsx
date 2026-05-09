import { useEffect, useState, useCallback } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { getRules, getFilterValues } from '../api';
import type { Rule, FilterValues } from '../types';

export default function RulesPage() {
  const [searchParams, setSearchParams] = useSearchParams();
  const [rules, setRules] = useState<Rule[]>([]);
  const [total, setTotal] = useState(0);
  const [filters, setFilters] = useState<FilterValues | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Get current filter values from URL
  const search = searchParams.get('search') || '';
  const severity = searchParams.get('severity') || '';
  const sourceFormat = searchParams.get('source_format') || '';
  const tactic = searchParams.get('tactic') || '';
  const tag = searchParams.get('tag') || '';
  const page = parseInt(searchParams.get('page') || '1', 10);
  const pageSize = 20;

  const loadRules = useCallback(async () => {
    setLoading(true);
    try {
      const data = await getRules({
        page,
        page_size: pageSize,
        search: search || undefined,
        severity: severity || undefined,
        source_format: sourceFormat || undefined,
        tactic: tactic || undefined,
        tag: tag || undefined,
      });
      setRules(data.rules);
      setTotal(data.total);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load rules');
    } finally {
      setLoading(false);
    }
  }, [page, search, severity, sourceFormat, tactic, tag]);

  useEffect(() => {
    loadRules();
  }, [loadRules]);

  useEffect(() => {
    getFilterValues()
      .then(setFilters)
      .catch(console.error);
  }, []);

  const updateFilter = (key: string, value: string) => {
    const newParams = new URLSearchParams(searchParams);
    if (value) {
      newParams.set(key, value);
    } else {
      newParams.delete(key);
    }
    // Reset to first page on filter change (not for page changes)
    if (key !== 'page') {
      newParams.set('page', '1');
    }
    setSearchParams(newParams);
  };

  const goToPage = (newPage: number) => {
    const newParams = new URLSearchParams(searchParams);
    newParams.set('page', String(newPage));
    setSearchParams(newParams);
  };

  const totalPages = Math.ceil(total / pageSize);

  return (
    <div>
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-bold text-gray-900">Rules Catalog</h1>
        <span className="text-sm text-gray-500">{total} rules</span>
      </div>

      {/* Filters */}
      <div className="bg-white border border-gray-200 rounded-lg p-4 mb-6">
        <div className="flex gap-4 flex-wrap">
          {/* Search */}
          <input
            type="text"
            placeholder="Search rules..."
            value={search}
            onChange={(e) => updateFilter('search', e.target.value)}
            className="border border-gray-300 rounded px-3 py-1.5 text-sm w-64"
          />

          {/* Severity */}
          <select
            value={severity}
            onChange={(e) => updateFilter('severity', e.target.value)}
            className="border border-gray-300 rounded px-3 py-1.5 text-sm"
          >
            <option value="">All Severities</option>
            {filters?.severities?.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>

          {/* Format */}
          <select
            value={sourceFormat}
            onChange={(e) => updateFilter('source_format', e.target.value)}
            className="border border-gray-300 rounded px-3 py-1.5 text-sm"
          >
            <option value="">All Formats</option>
            {filters?.formats?.map((f) => (
              <option key={f} value={f}>
                {f}
              </option>
            ))}
          </select>

          {/* Tactic */}
          <select
            value={tactic}
            onChange={(e) => updateFilter('tactic', e.target.value)}
            className="border border-gray-300 rounded px-3 py-1.5 text-sm"
          >
            <option value="">All Tactics</option>
            {filters?.tactics?.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          {/* Tag */}
          <select
            value={tag}
            onChange={(e) => updateFilter('tag', e.target.value)}
            className="border border-gray-300 rounded px-3 py-1.5 text-sm"
          >
            <option value="">All Tags</option>
            {filters?.tags?.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          {/* Clear Filters */}
          {(search || severity || sourceFormat || tactic || tag) && (
            <button
              onClick={() => setSearchParams({})}
              className="text-sm text-blue-600 hover:underline"
            >
              Clear filters
            </button>
          )}
        </div>
      </div>

      {/* Pagination - Top */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between mb-4">
          <span className="text-sm text-gray-500">
            Page {page} of {totalPages}
          </span>
          <div className="flex gap-2">
            <button
              disabled={page <= 1}
              onClick={() => goToPage(page - 1)}
              className="px-3 py-1 text-sm border border-gray-300 rounded disabled:opacity-50"
            >
              Previous
            </button>
            <button
              disabled={page >= totalPages}
              onClick={() => goToPage(page + 1)}
              className="px-3 py-1 text-sm border border-gray-300 rounded disabled:opacity-50"
            >
              Next
            </button>
          </div>
        </div>
      )}

      {/* Error */}
      {error && <div className="text-red-600 mb-4">Error: {error}</div>}

      {/* Rules Table */}
      <div className="bg-white border border-gray-200 rounded-lg overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-gray-50 border-b border-gray-200">
            <tr>
              <th className="text-left px-4 py-3 font-medium text-gray-600">Title</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600 w-24">Severity</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600 w-24">Format</th>
              <th className="text-left px-4 py-3 font-medium text-gray-600 w-48">Tactics</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-gray-500">
                  Loading...
                </td>
              </tr>
            ) : rules.length === 0 ? (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-gray-500">
                  No rules found
                </td>
              </tr>
            ) : (
              rules.map((rule) => (
                <tr key={rule.id} className="border-b border-gray-100 hover:bg-gray-50">
                  <td className="px-4 py-3">
                    <Link to={`/rules/${rule.id}`} className="text-blue-600 hover:underline">
                      {rule.title}
                    </Link>
                    <div className="text-xs text-gray-500 truncate max-w-md">
                      {rule.description}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <SeverityBadge severity={rule.severity} />
                  </td>
                  <td className="px-4 py-3">
                    <span className="text-xs bg-gray-100 px-2 py-1 rounded">
                      {rule.source_format}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex gap-1 flex-wrap">
                      {rule.mitre_tactics?.slice(0, 2).map((t) => (
                        <span key={t} className="text-xs bg-blue-50 text-blue-700 px-1.5 py-0.5 rounded">
                          {t}
                        </span>
                      ))}
                      {rule.mitre_tactics?.length > 2 && (
                        <span className="text-xs text-gray-500">+{rule.mitre_tactics.length - 2}</span>
                      )}
                    </div>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

    </div>
  );
}

function SeverityBadge({ severity }: { severity: string }) {
  const colors: Record<string, string> = {
    critical: 'bg-red-100 text-red-800',
    high: 'bg-orange-100 text-orange-800',
    medium: 'bg-yellow-100 text-yellow-800',
    low: 'bg-green-100 text-green-800',
    informational: 'bg-blue-100 text-blue-800',
  };
  const colorClass = colors[severity?.toLowerCase()] || 'bg-gray-100 text-gray-800';

  return (
    <span className={`text-xs px-2 py-1 rounded ${colorClass}`}>
      {severity}
    </span>
  );
}
