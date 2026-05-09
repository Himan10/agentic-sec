import { useEffect, useState } from 'react';
import { useParams, Link, useNavigate } from 'react-router-dom';
import { getRule } from '../api';
import type { Rule } from '../types';

const API_BASE = '/api/v1';

interface Comment {
  id: number;
  rule_id: string;
  author: string;
  comment_type: string;
  comment_text: string;
  created_at: string;
}

export default function RuleDetailPage() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const [rule, setRule] = useState<Rule | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Comments state
  const [comments, setComments] = useState<Comment[]>([]);
  const [commentsLoading, setCommentsLoading] = useState(false);

  useEffect(() => {
    if (!id) return;
    setLoading(true);
    getRule(id)
      .then(setRule)
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
    
    // Load comments
    loadComments(id);
  }, [id]);

  const loadComments = async (ruleId: string) => {
    setCommentsLoading(true);
    try {
      const res = await fetch(`${API_BASE}/comments/${ruleId}`);
      if (res.ok) {
        const data = await res.json();
        setComments(data);
      }
    } catch (err) {
      console.error('Failed to load comments:', err);
    } finally {
      setCommentsLoading(false);
    }
  };

  if (loading) {
    return <div className="text-gray-500">Loading...</div>;
  }

  if (error || !rule) {
    return (
      <div>
        <Link to="/rules" className="text-blue-600 hover:underline text-sm mb-4 inline-block">
          ← Back to Rules
        </Link>
        <div className="text-red-600">Error: {error || 'Rule not found'}</div>
      </div>
    );
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-4">
        <Link to="/rules" className="text-blue-600 hover:underline text-sm">
          ← Back to Rules
        </Link>
        <button
          onClick={() => navigate(`/review/${id}`)}
          className="flex items-center gap-2 px-4 py-2 bg-blue-600 text-white text-sm font-medium rounded-lg hover:bg-blue-700 transition-colors"
        >
          <span>🔍</span> AI Review Board
        </button>
      </div>

      {/* Header */}
      <div className="mb-6">
        <div className="flex items-center gap-3 mb-2">
          <h1 className="text-2xl font-bold text-gray-900">{rule.title}</h1>
          <SeverityBadge severity={rule.severity} />
          <span className="text-xs bg-gray-100 px-2 py-1 rounded">{rule.source_format}</span>
        </div>
        <p className="text-gray-600">{rule.description}</p>
      </div>

      <div className="grid grid-cols-3 gap-6">
        {/* Main Content */}
        <div className="col-span-2 space-y-6">
          {/* Query */}
          <Section title="Detection Query">
            <pre className="bg-gray-900 text-gray-100 p-4 rounded text-sm overflow-x-auto">
              {rule.query}
            </pre>
            <div className="text-xs text-gray-500 mt-2">
              Language: {rule.query_language}
            </div>
          </Section>

          {/* Raw Content */}
          <Section title="Raw Rule Content">
            <pre className="bg-gray-50 border border-gray-200 p-4 rounded text-xs overflow-x-auto max-h-96">
              {rule.raw_content}
            </pre>
          </Section>

          {/* Comments Section */}
          <Section title={`Comments (${comments.length})`}>
            {commentsLoading ? (
              <div className="text-gray-500 text-sm">Loading comments...</div>
            ) : comments.length === 0 ? (
              <div className="text-gray-500 text-sm">No comments yet.</div>
            ) : (
              <div className="space-y-3">
                {comments.map(c => (
                  <div key={c.id} className="p-3 border border-gray-200 rounded">
                    <div className="flex items-center gap-2 mb-2">
                      <span className="font-medium text-sm">{c.author}</span>
                      <CommentTypeBadge type={c.comment_type} />
                      <span className="text-xs text-gray-400 ml-auto">
                        {new Date(c.created_at).toLocaleString()}
                      </span>
                    </div>
                    <p className="text-sm text-gray-700 whitespace-pre-wrap">{c.comment_text}</p>
                  </div>
                ))}
              </div>
            )}
          </Section>
        </div>

        {/* Sidebar */}
        <div className="space-y-6">
          {/* Metadata */}
          <Section title="Metadata">
            <dl className="space-y-2 text-sm">
              <MetaItem label="Author" value={rule.author} />
              <MetaItem label="Status" value={rule.status} />
              <MetaItem label="Created" value={formatDate(rule.created_date)} />
              <MetaItem label="Modified" value={formatDate(rule.modified_date)} />
              <MetaItem label="Ingested" value={formatDate(rule.ingested_at)} />
            </dl>
          </Section>

          {/* MITRE ATT&CK */}
          <Section title="MITRE ATT&CK">
            {rule.mitre_tactics?.length > 0 && (
              <div className="mb-3">
                <div className="text-xs text-gray-500 mb-1">Tactics</div>
                <div className="flex flex-wrap gap-1">
                  {rule.mitre_tactics.map((t) => (
                    <span key={t} className="text-xs bg-blue-50 text-blue-700 px-2 py-1 rounded">
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {rule.mitre_techniques?.length > 0 && (
              <div>
                <div className="text-xs text-gray-500 mb-1">Techniques</div>
                <div className="flex flex-wrap gap-1">
                  {rule.mitre_techniques.map((t) => (
                    <span key={t} className="text-xs bg-purple-50 text-purple-700 px-2 py-1 rounded">
                      {t}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {rule.mitre_mappings?.length > 0 && (
              <div className="mt-3 pt-3 border-t border-gray-200">
                <div className="text-xs text-gray-500 mb-2">Detailed Mappings</div>
                {rule.mitre_mappings.map((m, i) => (
                  <div key={i} className="text-xs mb-1">
                    <span className="font-mono text-purple-600">{m.technique_id}</span>
                    <span className="text-gray-600"> - {m.technique_name}</span>
                  </div>
                ))}
              </div>
            )}
          </Section>

          {/* Tags */}
          {rule.tags?.length > 0 && (
            <Section title="Tags">
              <div className="flex flex-wrap gap-1">
                {rule.tags.map((t) => (
                  <span key={t} className="text-xs bg-gray-100 px-2 py-1 rounded">
                    {t}
                  </span>
                ))}
              </div>
            </Section>
          )}

          {/* References */}
          {rule.references?.length > 0 && (
            <Section title="References">
              <ul className="text-xs space-y-1">
                {rule.references.map((r, i) => (
                  <li key={i}>
                    <a
                      href={r}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-blue-600 hover:underline break-all"
                    >
                      {r}
                    </a>
                  </li>
                ))}
              </ul>
            </Section>
          )}

          {/* Data Sources */}
          {rule.data_sources?.length > 0 && (
            <Section title="Data Sources">
              {rule.data_sources.map((ds, i) => (
                <div key={i} className="text-xs text-gray-600 mb-1">
                  {[ds.category, ds.product, ds.service].filter(Boolean).join(' / ')}
                </div>
              ))}
            </Section>
          )}
        </div>
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="bg-white border border-gray-200 rounded-lg p-4">
      <h2 className="text-sm font-semibold text-gray-900 mb-3">{title}</h2>
      {children}
    </div>
  );
}

function MetaItem({ label, value }: { label: string; value: string | undefined }) {
  if (!value) return null;
  return (
    <div className="flex justify-between">
      <dt className="text-gray-500">{label}</dt>
      <dd className="text-gray-900">{value}</dd>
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

  return <span className={`text-xs px-2 py-1 rounded ${colorClass}`}>{severity}</span>;
}

function CommentTypeBadge({ type }: { type: string }) {
  const colors: Record<string, string> = {
    false_positive: 'bg-red-100 text-red-700',
    true_positive: 'bg-green-100 text-green-700',
    observation: 'bg-blue-100 text-blue-700',
    suggestion: 'bg-purple-100 text-purple-700',
    question: 'bg-yellow-100 text-yellow-700',
  };
  const labels: Record<string, string> = {
    false_positive: 'False Positive',
    true_positive: 'True Positive',
    observation: 'Observation',
    suggestion: 'Suggestion',
    question: 'Question',
  };
  const colorClass = colors[type] || 'bg-gray-100 text-gray-700';
  const label = labels[type] || type;

  return <span className={`text-xs px-2 py-0.5 rounded ${colorClass}`}>{label}</span>;
}

function formatDate(dateStr: string | undefined): string {
  if (!dateStr) return '-';
  try {
    return new Date(dateStr).toLocaleDateString();
  } catch {
    return dateStr;
  }
}
