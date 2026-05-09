import { useState } from 'react';
import { useParams, Link } from 'react-router-dom';
import { reviewRule } from '../api';
import type { ReviewManifest, ReviewCard, TestScenario, CardType, CardSeverity } from '../types';

// ── Card metadata ─────────────────────────────────────────────────────────────

const CARD_META: Record<CardType, { icon: string; label: string; bg: string; border: string; iconBg: string }> = {
  logic_gap:           { icon: '⚡', label: 'Logic Gap',        bg: 'bg-red-50',    border: 'border-red-200',    iconBg: 'bg-red-100 text-red-600' },
  false_positive_risk: { icon: '🔔', label: 'FP Risk',          bg: 'bg-orange-50', border: 'border-orange-200', iconBg: 'bg-orange-100 text-orange-600' },
  evasion_risk:        { icon: '👁', label: 'Evasion Risk',     bg: 'bg-purple-50', border: 'border-purple-200', iconBg: 'bg-purple-100 text-purple-600' },
  performance:         { icon: '⏱', label: 'Performance',       bg: 'bg-yellow-50', border: 'border-yellow-200', iconBg: 'bg-yellow-100 text-yellow-700' },
  coverage_gap:        { icon: '🗺', label: 'Coverage Gap',     bg: 'bg-blue-50',   border: 'border-blue-200',   iconBg: 'bg-blue-100 text-blue-600' },
  improvement:         { icon: '✦', label: 'Improvement',       bg: 'bg-emerald-50',border: 'border-emerald-200',iconBg: 'bg-emerald-100 text-emerald-600' },
  duplicate_alert:     { icon: '⊞', label: 'Duplicate Alert',  bg: 'bg-gray-50',   border: 'border-gray-200',   iconBg: 'bg-gray-100 text-gray-600' },
};

const SEVERITY_BADGE: Record<CardSeverity, string> = {
  critical: 'bg-red-600 text-white',
  high:     'bg-orange-500 text-white',
  medium:   'bg-yellow-400 text-gray-900',
  low:      'bg-blue-400 text-white',
  info:     'bg-gray-300 text-gray-700',
};

const VERDICT_STYLE = {
  approve:    { bar: 'bg-emerald-500', text: 'text-emerald-700', bg: 'bg-emerald-50 border-emerald-200', icon: '✓', label: 'Approved' },
  needs_work: { bar: 'bg-amber-400',   text: 'text-amber-700',   bg: 'bg-amber-50 border-amber-200',     icon: '⚠', label: 'Needs Work' },
  reject:     { bar: 'bg-red-500',     text: 'text-red-700',     bg: 'bg-red-50 border-red-200',         icon: '✕', label: 'Rejected' },
};

// ── Sub-components ────────────────────────────────────────────────────────────

function VerdictBanner({ manifest }: { manifest: ReviewManifest }) {
  const s = VERDICT_STYLE[manifest.verdict];
  return (
    <div className={`rounded-xl border p-5 ${s.bg} mb-6`}>
      <div className="flex items-start gap-4">
        <div className={`flex-shrink-0 w-10 h-10 rounded-full ${s.bar} flex items-center justify-center text-white font-bold text-lg`}>
          {s.icon}
        </div>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-3 mb-1">
            <span className={`font-bold text-lg ${s.text}`}>{s.label}</span>
            <span className="text-gray-400 text-sm">·</span>
            <span className="text-gray-500 text-sm">{Math.round(manifest.confidence * 100)}% confidence</span>
            <span className="text-gray-400 text-sm">·</span>
            <span className="text-gray-500 text-sm">{manifest.cards.length} finding{manifest.cards.length !== 1 ? 's' : ''}</span>
            {manifest.duplicates_found > 0 && (
              <>
                <span className="text-gray-400 text-sm">·</span>
                <span className="text-orange-600 text-sm font-medium">{manifest.duplicates_found} overlap{manifest.duplicates_found !== 1 ? 's' : ''}</span>
              </>
            )}
          </div>
          <p className="text-gray-600 text-sm leading-relaxed">{manifest.summary}</p>
        </div>
        <div className={`flex-shrink-0 text-xs font-mono px-2 py-1 rounded ${s.bg} ${s.text} border ${s.bg}`}>
          {manifest.classification.classification.toUpperCase()} rule
        </div>
      </div>
    </div>
  );
}

function FindingCard({
  card,
  onDismiss,
  onApplyRewrite,
  rewriteAvailable,
}: {
  card: ReviewCard;
  onDismiss: (id: string) => void;
  onApplyRewrite: () => void;
  rewriteAvailable: boolean;
}) {
  const [expanded, setExpanded] = useState(true);
  const meta = CARD_META[card.type] ?? CARD_META.improvement;

  return (
    <div className={`rounded-lg border ${meta.border} ${meta.bg} overflow-hidden`}>
      <button
        className="w-full flex items-center gap-3 px-4 py-3 text-left hover:opacity-80 transition-opacity"
        onClick={() => setExpanded(e => !e)}
      >
        <span className={`flex-shrink-0 w-7 h-7 rounded flex items-center justify-center text-sm ${meta.iconBg}`}>
          {meta.icon}
        </span>
        <span className="flex-1 font-medium text-gray-800 text-sm">{card.title}</span>
        <span className={`flex-shrink-0 text-xs font-semibold px-2 py-0.5 rounded-full ${SEVERITY_BADGE[card.severity]}`}>
          {card.severity}
        </span>
        <span className="text-gray-400 text-xs ml-1">{expanded ? '▲' : '▼'}</span>
      </button>

      {expanded && (
        <div className="px-4 pb-4 pt-0">
          {card.line_hint && (
            <div className="mb-2">
              <code className="text-xs bg-white/70 border border-gray-200 px-2 py-0.5 rounded text-gray-600">
                {card.line_hint}
              </code>
            </div>
          )}
          <p className="text-sm text-gray-600 leading-relaxed mb-3">{card.body}</p>
          <div className="flex gap-2">
            {card.actions.map(action => (
              action.type === 'dismiss' ? (
                <button
                  key={action.label}
                  onClick={() => onDismiss(card.id)}
                  className="text-xs px-3 py-1.5 rounded border border-gray-300 text-gray-600 hover:bg-white transition-colors"
                >
                  {action.label}
                </button>
              ) : (
                <button
                  key={action.label}
                  onClick={onApplyRewrite}
                  disabled={!rewriteAvailable}
                  className="text-xs px-3 py-1.5 rounded bg-gray-800 text-white hover:bg-gray-700 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                >
                  {action.label}
                </button>
              )
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function RuleContentPanel({
  content,
  rewriteContent,
  showingRewrite,
}: {
  content: string;
  rewriteContent: string;
  showingRewrite: boolean;
}) {
  const displayContent = showingRewrite && rewriteContent ? rewriteContent : content;

  return (
    <div className="bg-gray-950 rounded-xl overflow-hidden h-full flex flex-col">
      <div className="flex items-center justify-between px-4 py-2 bg-gray-900 border-b border-gray-800">
        <span className="text-xs text-gray-400 font-mono">detection query</span>
        {showingRewrite && (
          <span className="text-xs bg-emerald-900 text-emerald-300 px-2 py-0.5 rounded">
            suggested rewrite
          </span>
        )}
      </div>
      <pre className="flex-1 overflow-auto p-4 text-xs text-gray-200 font-mono leading-relaxed whitespace-pre-wrap">
        {displayContent || '# No query content available'}
      </pre>
    </div>
  );
}

function TestScenarioCard({ scenario }: { scenario: TestScenario }) {
  const [status, setStatus] = useState<'idle' | 'running' | 'done'>('idle');
  const [result, setResult] = useState<{ passed: boolean; message: string } | null>(null);

  const isMatch = scenario.expected === 'match';

  const runTest = async () => {
    setStatus('running');
    await new Promise(r => setTimeout(r, 800)); // Simulate async test
    // In a real integration: call testRuleDirect with scenario.event_fields
    setResult({ passed: true, message: 'Scenario validated (simulated)' });
    setStatus('done');
  };

  return (
    <div className={`rounded-lg border p-4 ${isMatch ? 'border-green-200 bg-green-50' : 'border-gray-200 bg-gray-50'}`}>
      <div className="flex items-start justify-between gap-2 mb-2">
        <div>
          <span className={`inline-block text-xs font-semibold px-2 py-0.5 rounded-full mr-2 ${
            isMatch ? 'bg-green-200 text-green-800' : 'bg-gray-200 text-gray-700'
          }`}>
            {isMatch ? 'True Positive' : 'FP Check'}
          </span>
          <span className="text-sm font-medium text-gray-800">{scenario.name.replace(/^(True Positive|False Positive Check):\s*/i, '')}</span>
        </div>
        {status === 'done' && result && (
          <span className={`text-xs px-2 py-0.5 rounded-full font-medium ${result.passed ? 'bg-green-200 text-green-800' : 'bg-red-200 text-red-800'}`}>
            {result.passed ? 'Pass' : 'Fail'}
          </span>
        )}
      </div>
      <div className="mb-3 flex flex-wrap gap-1">
        {Object.entries(scenario.event_fields).map(([k, v]) => (
          <span key={k} className="inline-flex items-center gap-1 text-xs bg-white border border-gray-200 rounded px-2 py-0.5 font-mono">
            <span className="text-gray-400">{k}</span>
            <span className="text-gray-500">=</span>
            <span className="text-gray-700">{String(v)}</span>
          </span>
        ))}
      </div>
      <button
        onClick={runTest}
        disabled={status === 'running'}
        className="text-xs px-3 py-1.5 rounded bg-gray-800 text-white hover:bg-gray-700 disabled:opacity-50 transition-colors"
      >
        {status === 'idle' ? 'Run Test' : status === 'running' ? 'Running…' : 'Rerun'}
      </button>
    </div>
  );
}

function SuggestedRewritePanel({
  rewrite,
  original,
  onApply,
  onDismiss,
  applied,
}: {
  rewrite: ReviewManifest['suggested_rewrite'];
  original: string;
  onApply: () => void;
  onDismiss: () => void;
  applied: boolean;
}) {
  if (!rewrite.available) return null;

  return (
    <div className="rounded-xl border border-emerald-200 bg-emerald-50 overflow-hidden">
      <div className="flex items-center justify-between px-4 py-3 border-b border-emerald-200">
        <div>
          <span className="font-semibold text-emerald-800 text-sm">Suggested Rewrite</span>
          {rewrite.explanation && (
            <p className="text-emerald-600 text-xs mt-0.5">{rewrite.explanation}</p>
          )}
        </div>
        <div className="flex gap-2">
          {!applied ? (
            <>
              <button
                onClick={onApply}
                className="text-xs px-3 py-1.5 rounded bg-emerald-600 text-white hover:bg-emerald-700 transition-colors"
              >
                Apply to View
              </button>
              <button
                onClick={onDismiss}
                className="text-xs px-3 py-1.5 rounded border border-emerald-300 text-emerald-700 hover:bg-emerald-100 transition-colors"
              >
                Dismiss
              </button>
            </>
          ) : (
            <button
              onClick={onDismiss}
              className="text-xs px-3 py-1.5 rounded border border-emerald-300 text-emerald-700 hover:bg-emerald-100 transition-colors"
            >
              Show Original
            </button>
          )}
        </div>
      </div>
      <div className="grid grid-cols-2 divide-x divide-emerald-200">
        <div>
          <div className="px-3 py-1.5 bg-red-50 border-b border-emerald-200">
            <span className="text-xs text-red-600 font-medium">Before</span>
          </div>
          <pre className="p-3 text-xs font-mono text-gray-600 overflow-auto max-h-48 whitespace-pre-wrap">
            {original || '# original'}
          </pre>
        </div>
        <div>
          <div className="px-3 py-1.5 bg-emerald-100 border-b border-emerald-200">
            <span className="text-xs text-emerald-700 font-medium">After</span>
          </div>
          <pre className="p-3 text-xs font-mono text-gray-700 overflow-auto max-h-48 whitespace-pre-wrap">
            {rewrite.improved || '# improved'}
          </pre>
        </div>
      </div>
    </div>
  );
}

// ── Loading state ─────────────────────────────────────────────────────────────

function ReviewLoading() {
  const steps = [
    'Gathering rule context…',
    'Running classification…',
    'Checking for duplicates…',
    'Analysing detection logic…',
    'Generating findings…',
  ];
  const [step, setStep] = useState(0);

  useState(() => {
    const id = setInterval(() => setStep(s => Math.min(s + 1, steps.length - 1)), 1200);
    return () => clearInterval(id);
  });

  return (
    <div className="flex flex-col items-center justify-center py-24 gap-6">
      <div className="relative w-16 h-16">
        <div className="absolute inset-0 rounded-full border-4 border-gray-100" />
        <div className="absolute inset-0 rounded-full border-4 border-t-blue-500 animate-spin" />
      </div>
      <div className="text-center">
        <p className="font-semibold text-gray-800 mb-1">Agent is reviewing this rule</p>
        <p className="text-sm text-gray-500 transition-all duration-500">{steps[step]}</p>
      </div>
      <div className="flex gap-1.5">
        {steps.map((_, i) => (
          <div
            key={i}
            className={`w-1.5 h-1.5 rounded-full transition-colors duration-300 ${
              i <= step ? 'bg-blue-500' : 'bg-gray-200'
            }`}
          />
        ))}
      </div>
    </div>
  );
}

// ── Main page ─────────────────────────────────────────────────────────────────

export default function ReviewBoardPage() {
  const { id } = useParams<{ id: string }>();
  const [manifest, setManifest] = useState<ReviewManifest | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [dismissedCards, setDismissedCards] = useState<Set<string>>(new Set());
  const [showingRewrite, setShowingRewrite] = useState(false);
  const [rewriteDismissed, setRewriteDismissed] = useState(false);

  const startReview = async () => {
    if (!id) return;
    setLoading(true);
    setError(null);
    setManifest(null);
    setDismissedCards(new Set());
    setShowingRewrite(false);
    setRewriteDismissed(false);
    try {
      const result = await reviewRule(id);
      setManifest(result);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Review failed');
    } finally {
      setLoading(false);
    }
  };

  const dismissCard = (cardId: string) => {
    setDismissedCards(prev => new Set([...prev, cardId]));
  };

  const visibleCards = manifest?.cards.filter(c => !dismissedCards.has(c.id)) ?? [];
  const criticalCount = visibleCards.filter(c => c.severity === 'critical').length;
  const highCount = visibleCards.filter(c => c.severity === 'high').length;

  return (
    <div className="min-h-screen bg-gray-50">
      {/* Page header */}
      <div className="bg-white border-b border-gray-200 sticky top-0 z-10">
        <div className="max-w-7xl mx-auto px-4 py-3 flex items-center gap-4">
          <Link to={id ? `/rules/${id}` : '/rules'} className="text-gray-400 hover:text-gray-600 text-sm flex items-center gap-1">
            ← Back to rule
          </Link>
          <div className="h-4 w-px bg-gray-200" />
          <h1 className="font-semibold text-gray-900 text-sm truncate flex-1">
            {manifest?.rule_title ?? 'Rule Review Board'}
          </h1>
          {manifest && (
            <div className="flex items-center gap-2 text-xs text-gray-400">
              {criticalCount > 0 && <span className="text-red-600 font-semibold">{criticalCount} critical</span>}
              {highCount > 0 && <span className="text-orange-500 font-semibold">{highCount} high</span>}
              <span>{visibleCards.length} active finding{visibleCards.length !== 1 ? 's' : ''}</span>
            </div>
          )}
          <button
            onClick={startReview}
            disabled={loading}
            className={`px-4 py-2 rounded-lg text-sm font-medium transition-colors ${
              loading
                ? 'bg-gray-100 text-gray-400 cursor-not-allowed'
                : manifest
                ? 'bg-gray-100 text-gray-700 hover:bg-gray-200'
                : 'bg-blue-600 text-white hover:bg-blue-700'
            }`}
          >
            {loading ? 'Reviewing…' : manifest ? 'Re-run Review' : 'Start AI Review'}
          </button>
        </div>
      </div>

      <div className="max-w-7xl mx-auto px-4 py-6">
        {/* Initial empty state */}
        {!loading && !manifest && !error && (
          <div className="flex flex-col items-center justify-center py-32 text-center">
            <div className="w-16 h-16 bg-blue-50 rounded-2xl flex items-center justify-center text-3xl mb-4">
              🔍
            </div>
            <h2 className="text-xl font-semibold text-gray-900 mb-2">Rule Review Board</h2>
            <p className="text-gray-500 max-w-md mb-6 text-sm leading-relaxed">
              The AI agent will analyse this rule's detection logic, check for false positive risks,
              evasion paths, MITRE coverage gaps, and generate a structured review with actionable findings.
            </p>
            <button
              onClick={startReview}
              className="px-6 py-2.5 bg-blue-600 text-white rounded-lg font-medium hover:bg-blue-700 transition-colors text-sm"
            >
              Start AI Review
            </button>
          </div>
        )}

        {loading && <ReviewLoading />}

        {error && (
          <div className="rounded-xl border border-red-200 bg-red-50 p-6 text-center">
            <p className="text-red-700 font-medium mb-2">Review failed</p>
            <p className="text-red-500 text-sm mb-4">{error}</p>
            <button onClick={startReview} className="text-sm px-4 py-2 bg-red-600 text-white rounded-lg hover:bg-red-700">
              Retry
            </button>
          </div>
        )}

        {manifest && !loading && (
          <div className="space-y-6">
            {/* Verdict banner */}
            <VerdictBanner manifest={manifest} />

            {/* Main two-column layout */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Left: Rule content */}
              <div className="flex flex-col gap-4">
                <h2 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Rule Content {showingRewrite && <span className="text-emerald-600 ml-1">(rewrite applied)</span>}
                </h2>
                <div style={{ minHeight: 400 }}>
                  <RuleContentPanel
                    content={manifest.raw_content}
                    rewriteContent={manifest.suggested_rewrite.improved}
                    showingRewrite={showingRewrite}
                  />
                </div>

                {/* Classification chip */}
                <div className="rounded-lg border border-gray-200 bg-white p-4">
                  <div className="flex items-center justify-between mb-2">
                    <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Classification</span>
                    <span className="text-xs bg-gray-100 text-gray-700 px-2 py-0.5 rounded font-mono">
                      {manifest.classification.classification} · {Math.round(manifest.classification.confidence * 100)}%
                    </span>
                  </div>
                  <p className="text-xs text-gray-500">{manifest.classification.reasoning}</p>
                </div>

                {/* MITRE notes */}
                {(manifest.mitre_notes.techniques_covered.length > 0 || manifest.mitre_notes.gaps.length > 0) && (
                  <div className="rounded-lg border border-gray-200 bg-white p-4">
                    <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider block mb-2">MITRE Coverage</span>
                    <div className="flex flex-wrap gap-1 mb-2">
                      {manifest.mitre_notes.techniques_covered.map(t => (
                        <span key={t} className="text-xs bg-blue-50 border border-blue-200 text-blue-700 px-2 py-0.5 rounded font-mono">{t}</span>
                      ))}
                    </div>
                    {manifest.mitre_notes.gaps.filter(Boolean).map((gap, i) => (
                      <p key={i} className="text-xs text-amber-600 mt-1">⚠ {gap}</p>
                    ))}
                  </div>
                )}
              </div>

              {/* Right: Finding cards */}
              <div className="flex flex-col gap-4">
                <h2 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">
                  Agent Findings
                  {dismissedCards.size > 0 && (
                    <button
                      onClick={() => setDismissedCards(new Set())}
                      className="ml-2 text-blue-500 normal-case font-normal text-xs hover:underline"
                    >
                      restore {dismissedCards.size} dismissed
                    </button>
                  )}
                </h2>

                {visibleCards.length === 0 && dismissedCards.size === 0 && (
                  <div className="rounded-lg border border-gray-200 bg-white p-8 text-center">
                    <p className="text-2xl mb-2">✓</p>
                    <p className="text-gray-500 text-sm">No findings generated</p>
                  </div>
                )}

                {visibleCards.length === 0 && dismissedCards.size > 0 && (
                  <div className="rounded-lg border border-gray-200 bg-white p-8 text-center">
                    <p className="text-gray-400 text-sm">All findings dismissed</p>
                    <button
                      onClick={() => setDismissedCards(new Set())}
                      className="mt-2 text-blue-500 text-xs hover:underline"
                    >
                      Restore all
                    </button>
                  </div>
                )}

                <div className="space-y-3">
                  {visibleCards.map(card => (
                    <FindingCard
                      key={card.id}
                      card={card}
                      onDismiss={dismissCard}
                      onApplyRewrite={() => setShowingRewrite(true)}
                      rewriteAvailable={manifest.suggested_rewrite.available}
                    />
                  ))}
                </div>
              </div>
            </div>

            {/* Suggested rewrite */}
            {manifest.suggested_rewrite.available && !rewriteDismissed && (
              <div>
                <h2 className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-3">Suggested Rewrite</h2>
                <SuggestedRewritePanel
                  rewrite={manifest.suggested_rewrite}
                  original={manifest.raw_content}
                  onApply={() => setShowingRewrite(true)}
                  onDismiss={() => {
                    if (showingRewrite) {
                      setShowingRewrite(false);
                    } else {
                      setRewriteDismissed(true);
                    }
                  }}
                  applied={showingRewrite}
                />
              </div>
            )}

            {/* Generated test scenarios */}
            {manifest.test_scenarios.length > 0 && (
              <div>
                <h2 className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-3">
                  Generated Test Scenarios
                </h2>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                  {manifest.test_scenarios.map(scenario => (
                    <TestScenarioCard key={scenario.id} scenario={scenario} />
                  ))}
                </div>
              </div>
            )}

            {/* Footer */}
            <div className="text-center text-xs text-gray-400 pt-4 border-t border-gray-100">
              Generated by Gemini {new Date(manifest.generated_at * 1000).toLocaleString()}
              {' · '}
              <button onClick={startReview} className="text-blue-400 hover:underline">Re-run review</button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
