import { useState, useRef, useEffect, useCallback } from 'react';
import { useNavigate } from 'react-router-dom';
import type { ReviewManifest } from '../types';
import AttackGraph, { type AttackGraphData } from '../components/AttackGraph';

const STORAGE_KEY = 'angetic_chat_history';
const MAX_CLOUDTRAIL_EVENTS = 120;

// ── Types ─────────────────────────────────────────────────────────────────────

interface ChatMsg {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  thinkingSteps: string[];
  toolCalls: ToolCallEvent[];
}

interface ToolCallEvent {
  name: string;
  args: Record<string, unknown>;
}

interface RuleRow {
  id: string;
  title: string;
  severity: string;
  source_format: string;
  status: string;
  mitre_tactics: string[];
  mitre_techniques: string[];
  description: string;
  author: string;
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const uid = () => Math.random().toString(36).slice(2);

function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = (e: React.MouseEvent) => {
    e.stopPropagation();
    navigator.clipboard.writeText(text).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  };
  return (
    <button
      onClick={copy}
      title="Copy ID"
      className="text-gray-300 hover:text-gray-500 transition-colors flex-shrink-0"
    >
      {copied ? (
        <svg className="w-3 h-3 text-emerald-500" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2.5} d="M5 13l4 4L19 7" />
        </svg>
      ) : (
        <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M8 16H6a2 2 0 01-2-2V6a2 2 0 012-2h8a2 2 0 012 2v2m-6 12h8a2 2 0 002-2v-8a2 2 0 00-2-2h-8a2 2 0 00-2 2v8a2 2 0 002 2z" />
        </svg>
      )}
    </button>
  );
}

const SEV_COLOR: Record<string, string> = {
  critical: 'bg-red-600 text-white',
  high:     'bg-orange-500 text-white',
  medium:   'bg-yellow-400 text-gray-900',
  low:      'bg-blue-400 text-white',
  info:     'bg-gray-300 text-gray-700',
};

const OVERLAP_LABEL: Record<string, { label: string; color: string }> = {
  exact_duplicate:    { label: 'Exact Duplicate',    color: 'bg-red-100 text-red-700 border-red-200' },
  near_duplicate:     { label: 'Near Duplicate',     color: 'bg-orange-100 text-orange-700 border-orange-200' },
  functional_overlap: { label: 'Functional Overlap', color: 'bg-yellow-100 text-yellow-700 border-yellow-200' },
  mitre_overlap:      { label: 'MITRE Overlap',      color: 'bg-blue-100 text-blue-700 border-blue-200' },
  partial_overlap:    { label: 'Partial Overlap',    color: 'bg-gray-100 text-gray-700 border-gray-200' },
};

const VERDICT_STYLE = {
  approve:    { bar: 'bg-emerald-500', text: 'text-emerald-700', bg: 'bg-emerald-50 border-emerald-200', icon: '✓', label: 'Approved' },
  needs_work: { bar: 'bg-amber-400',   text: 'text-amber-700',   bg: 'bg-amber-50 border-amber-200',     icon: '⚠', label: 'Needs Work' },
  reject:     { bar: 'bg-red-500',     text: 'text-red-700',     bg: 'bg-red-50 border-red-200',         icon: '✕', label: 'Rejected' },
};

const CARD_META: Record<string, { icon: string; border: string; bg: string }> = {
  logic_gap:           { icon: '⚡', border: 'border-red-200',    bg: 'bg-red-50' },
  false_positive_risk: { icon: '🔔', border: 'border-orange-200', bg: 'bg-orange-50' },
  evasion_risk:        { icon: '👁', border: 'border-purple-200', bg: 'bg-purple-50' },
  performance:         { icon: '⏱', border: 'border-yellow-200', bg: 'bg-yellow-50' },
  coverage_gap:        { icon: '🗺', border: 'border-blue-200',   bg: 'bg-blue-50' },
  improvement:         { icon: '✦', border: 'border-emerald-200', bg: 'bg-emerald-50' },
  duplicate_alert:     { icon: '⊞', border: 'border-gray-200',   bg: 'bg-gray-50' },
};

// ── Tool widgets ──────────────────────────────────────────────────────────────

function RuleListWidget({ args }: { args: Record<string, unknown> }) {
  const navigate = useNavigate();
  const rules = (args.rules as RuleRow[]) ?? [];
  const highlight = (args.highlight as string) ?? '';

  if (rules.length === 0) {
    return (
      <div className="rounded-xl border border-gray-200 bg-white p-6 text-center text-sm text-gray-400">
        No rules matched your search.
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-gray-200 bg-white overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-gray-100 bg-gray-50">
        <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">
          Detection Rules
        </span>
        <span className="text-xs text-gray-400">{rules.length} result{rules.length !== 1 ? 's' : ''}{highlight ? ` · ${highlight}` : ''}</span>
      </div>
      <div className="divide-y divide-gray-100">
        {rules.map(r => (
          <div key={r.id} className="flex items-center gap-3 px-4 py-3 hover:bg-gray-50 transition-colors">
            <span className={`flex-shrink-0 text-xs font-semibold px-2 py-0.5 rounded-full ${SEV_COLOR[r.severity] ?? 'bg-gray-100 text-gray-600'}`}>
              {r.severity}
            </span>
            <div className="flex-1 min-w-0">
              <p className="text-sm font-medium text-gray-900 truncate">{r.title}</p>
              <div className="flex items-center gap-1.5 mt-0.5">
                <span className="text-xs font-mono text-gray-300">{r.id.slice(0, 8)}…</span>
                <CopyButton text={r.id} />
                {r.description && (
                  <span className="text-xs text-gray-400 truncate">{r.description}</span>
                )}
              </div>
            </div>
            <div className="flex items-center gap-2 flex-shrink-0">
              <span className="text-xs text-gray-400 font-mono">{r.source_format}</span>
              {r.mitre_tactics.slice(0, 2).map(t => (
                <span key={t} className="text-xs bg-blue-50 text-blue-600 border border-blue-100 px-1.5 py-0.5 rounded hidden sm:inline">
                  {t}
                </span>
              ))}
              <button
                onClick={() => navigate(`/review/${r.id}`)}
                className="text-xs px-2.5 py-1 bg-gray-900 text-white rounded hover:bg-gray-700 transition-colors"
              >
                Review
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function RuleReviewWidget({ args }: { args: Record<string, unknown> }) {
  const navigate = useNavigate();
  const manifest = args.manifest as ReviewManifest;
  const [dismissed, setDismissed] = useState<Set<string>>(new Set());

  if (!manifest) return null;

  const vs = VERDICT_STYLE[manifest.verdict] ?? VERDICT_STYLE.needs_work;
  const visibleCards = manifest.cards.filter(c => !dismissed.has(c.id)).slice(0, 4);

  return (
    <div className="rounded-xl border border-gray-200 bg-white overflow-hidden">
      {/* Verdict header */}
      <div className={`flex items-center gap-3 px-4 py-3 border-b ${vs.bg}`}>
        <span className={`w-7 h-7 rounded-full ${vs.bar} flex items-center justify-center text-white text-sm font-bold flex-shrink-0`}>
          {vs.icon}
        </span>
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2">
            <span className={`font-semibold text-sm ${vs.text}`}>{vs.label}</span>
            <span className="text-gray-400 text-xs">·</span>
            <span className="text-gray-500 text-xs">{Math.round(manifest.confidence * 100)}% confidence</span>
            <span className="text-gray-400 text-xs">·</span>
            <span className="text-gray-500 text-xs">{manifest.cards.length} finding{manifest.cards.length !== 1 ? 's' : ''}</span>
          </div>
          <p className="text-xs text-gray-500 mt-0.5 truncate">{manifest.rule_title}</p>
        </div>
        <button
          onClick={() => navigate(`/review/${manifest.rule_id}`)}
          className="flex-shrink-0 text-xs px-3 py-1.5 bg-gray-900 text-white rounded-lg hover:bg-gray-700 transition-colors"
        >
          Full Review →
        </button>
      </div>

      {/* Summary */}
      <p className="px-4 py-3 text-sm text-gray-600 border-b border-gray-100">{manifest.summary}</p>

      {/* Finding cards */}
      {visibleCards.length > 0 && (
        <div className="p-3 space-y-2">
          {visibleCards.map(card => {
            const meta = CARD_META[card.type] ?? CARD_META.improvement;
            return (
              <div key={card.id} className={`rounded-lg border ${meta.border} ${meta.bg} px-3 py-2.5`}>
                <div className="flex items-start gap-2">
                  <span className="text-base flex-shrink-0 mt-0.5">{meta.icon}</span>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="text-sm font-medium text-gray-800">{card.title}</span>
                      <span className={`text-xs px-1.5 py-0.5 rounded-full font-semibold ${SEV_COLOR[card.severity] ?? ''}`}>
                        {card.severity}
                      </span>
                    </div>
                    <p className="text-xs text-gray-500 leading-relaxed">{card.body}</p>
                  </div>
                  <button
                    onClick={() => setDismissed(d => new Set([...d, card.id]))}
                    className="text-gray-300 hover:text-gray-500 flex-shrink-0 text-xs"
                  >
                    ✕
                  </button>
                </div>
              </div>
            );
          })}
          {manifest.cards.length > 4 && (
            <p className="text-xs text-gray-400 text-center pt-1">
              +{manifest.cards.length - 4} more findings in full review
            </p>
          )}
        </div>
      )}
    </div>
  );
}

function CoverageMapWidget({ args }: { args: Record<string, unknown> }) {
  type TacticRow = { tactic_name: string; rule_count: number };
  const tactics = (args.tactics as TacticRow[]) ?? [];
  const gaps = (args.gaps as string[]) ?? [];
  const totalTech = (args.total_techniques as number) ?? 0;
  const totalRules = (args.total_rules as number) ?? 0;

  const maxCount = Math.max(...tactics.map(t => t.rule_count), 1);

  return (
    <div className="rounded-xl border border-gray-200 bg-white overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-gray-100 bg-gray-50">
        <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">MITRE ATT&CK Coverage</span>
        <span className="text-xs text-gray-400">{totalTech} techniques · {totalRules} rules</span>
      </div>

      {/* Tactic grid */}
      <div className="p-4 grid grid-cols-2 sm:grid-cols-3 gap-2">
        {tactics.map(t => {
          const pct = Math.round((t.rule_count / maxCount) * 100);
          const color = t.rule_count === 0 ? 'bg-red-50 border-red-200' : pct > 60 ? 'bg-emerald-50 border-emerald-200' : 'bg-yellow-50 border-yellow-200';
          const textColor = t.rule_count === 0 ? 'text-red-600' : pct > 60 ? 'text-emerald-700' : 'text-yellow-700';
          return (
            <div key={t.tactic_name} className={`rounded-lg border p-3 ${color}`}>
              <p className={`text-xs font-semibold ${textColor} truncate`}>{t.tactic_name}</p>
              <div className="flex items-center gap-2 mt-1.5">
                <div className="flex-1 h-1 bg-white/60 rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full ${t.rule_count === 0 ? 'bg-red-300' : pct > 60 ? 'bg-emerald-400' : 'bg-yellow-400'}`}
                    style={{ width: `${pct}%` }}
                  />
                </div>
                <span className={`text-xs font-mono ${textColor}`}>{t.rule_count}</span>
              </div>
            </div>
          );
        })}

        {/* Gap tiles */}
        {gaps.slice(0, 3).map(gap => (
          <div key={gap} className="rounded-lg border border-red-200 bg-red-50 p-3">
            <p className="text-xs font-semibold text-red-600 truncate">{gap}</p>
            <p className="text-xs text-red-400 mt-1">No coverage</p>
          </div>
        ))}
      </div>

      {gaps.length > 0 && (
        <div className="px-4 pb-3 border-t border-gray-100 pt-3">
          <p className="text-xs font-semibold text-gray-500 mb-1">Coverage Gaps</p>
          <div className="flex flex-wrap gap-1">
            {gaps.map(g => (
              <span key={g} className="text-xs bg-red-50 border border-red-200 text-red-600 px-2 py-0.5 rounded-full">{g}</span>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function DuplicateGroupsWidget({ args }: { args: Record<string, unknown> }) {
  type DupGroup = {
    group_id: number;
    overlap_type: string;
    rules: { id: string; title: string; source_format: string }[];
    similarity_score: number;
    recommendation?: string;
  };

  const groups = (args.groups as DupGroup[]) ?? [];
  const total = (args.total as number) ?? groups.length;
  const summary = (args.summary as Record<string, number>) ?? {};

  if (groups.length === 0) {
    return (
      <div className="rounded-xl border border-emerald-200 bg-emerald-50 p-6 text-center">
        <p className="text-emerald-700 font-medium text-sm">No duplicates found</p>
        <p className="text-emerald-500 text-xs mt-1">Your rule library has no significant overlaps.</p>
      </div>
    );
  }

  const summaryEntries = Object.entries(summary).filter(([, v]) => (v as number) > 0);

  return (
    <div className="rounded-xl border border-gray-200 bg-white overflow-hidden">
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-gray-100 bg-gray-50">
        <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Duplicate Analysis</span>
        <span className="text-xs text-orange-600 font-medium">{total} overlap group{total !== 1 ? 's' : ''}</span>
      </div>

      {summaryEntries.length > 0 && (
        <div className="flex gap-3 px-4 py-3 border-b border-gray-100 flex-wrap">
          {summaryEntries.map(([k, v]) => {
            const meta = OVERLAP_LABEL[k] ?? { label: k, color: 'bg-gray-100 text-gray-600 border-gray-200' };
            return (
              <span key={k} className={`text-xs px-2 py-0.5 rounded-full border font-medium ${meta.color}`}>
                {v as number} {meta.label}
              </span>
            );
          })}
        </div>
      )}

      <div className="divide-y divide-gray-100">
        {groups.map(g => {
          const ol = OVERLAP_LABEL[g.overlap_type] ?? { label: g.overlap_type, color: 'bg-gray-100 text-gray-600 border-gray-200' };
          const pct = Math.round((g.similarity_score ?? 0) * 100);
          return (
            <div key={g.group_id} className="px-4 py-3">
              <div className="flex items-center gap-2 mb-2">
                <span className={`text-xs px-2 py-0.5 rounded-full border font-medium ${ol.color}`}>{ol.label}</span>
                <div className="flex items-center gap-1.5 ml-auto">
                  <div className="w-16 h-1.5 bg-gray-100 rounded-full overflow-hidden">
                    <div className="h-full bg-orange-400 rounded-full" style={{ width: `${pct}%` }} />
                  </div>
                  <span className="text-xs text-gray-400">{pct}%</span>
                </div>
              </div>
              <div className="space-y-1">
                {g.rules.map(r => (
                  <div key={r.id} className="flex items-center gap-2 text-xs text-gray-600">
                    <span className="font-mono text-gray-400">{r.source_format}</span>
                    <span className="truncate">{r.title}</span>
                  </div>
                ))}
              </div>
              {g.recommendation && (
                <p className="text-xs text-gray-400 mt-2 italic">{g.recommendation}</p>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function StatsWidget({ args }: { args: Record<string, unknown> }) {
  const total = (args.total_rules as number) ?? 0;
  const byFormat = (args.by_format as Record<string, number>) ?? {};
  const bySeverity = (args.by_severity as Record<string, number>) ?? {};
  const techs = (args.techniques_covered as number) ?? 0;
  const tactics = (args.tactics_covered as number) ?? 0;

  const sevOrder = ['critical', 'high', 'medium', 'low', 'informational'];
  const maxSev = Math.max(...Object.values(bySeverity), 1);
  const maxFmt = Math.max(...Object.values(byFormat), 1);

  return (
    <div className="rounded-xl border border-gray-200 bg-white overflow-hidden">
      <div className="px-4 py-2.5 border-b border-gray-100 bg-gray-50">
        <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Library Overview</span>
      </div>

      {/* KPI row */}
      <div className="grid grid-cols-3 divide-x divide-gray-100 border-b border-gray-100">
        {[
          { label: 'Total Rules', value: total, color: 'text-gray-900' },
          { label: 'Techniques', value: techs, color: 'text-blue-600' },
          { label: 'Tactics', value: tactics, color: 'text-purple-600' },
        ].map(kpi => (
          <div key={kpi.label} className="px-4 py-4 text-center">
            <p className={`text-2xl font-bold ${kpi.color}`}>{kpi.value}</p>
            <p className="text-xs text-gray-400 mt-0.5">{kpi.label}</p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-2 gap-0 divide-x divide-gray-100">
        {/* Severity breakdown */}
        <div className="px-4 py-4">
          <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-3">By Severity</p>
          <div className="space-y-2">
            {sevOrder.filter(s => bySeverity[s]).map(s => (
              <div key={s} className="flex items-center gap-2">
                <span className={`text-xs font-semibold px-1.5 py-0.5 rounded w-16 text-center ${SEV_COLOR[s] ?? 'bg-gray-100 text-gray-600'}`}>{s}</span>
                <div className="flex-1 h-1.5 bg-gray-100 rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full bg-gray-400"
                    style={{ width: `${Math.round((bySeverity[s] / maxSev) * 100)}%` }}
                  />
                </div>
                <span className="text-xs text-gray-500 w-6 text-right">{bySeverity[s]}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Format breakdown */}
        <div className="px-4 py-4">
          <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-3">By Format</p>
          <div className="space-y-2">
            {Object.entries(byFormat).map(([fmt, cnt]) => (
              <div key={fmt} className="flex items-center gap-2">
                <span className="text-xs font-mono text-gray-600 w-16">{fmt}</span>
                <div className="flex-1 h-1.5 bg-gray-100 rounded-full overflow-hidden">
                  <div
                    className="h-full rounded-full bg-blue-400"
                    style={{ width: `${Math.round((cnt / maxFmt) * 100)}%` }}
                  />
                </div>
                <span className="text-xs text-gray-500 w-6 text-right">{cnt}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

function AttackGraphWidget({ args }: { args: Record<string, unknown> }) {
  const graph = args.graph as AttackGraphData | undefined;
  if (!graph) return null;
  return <AttackGraph graph={graph} />;
}

function DashboardWidget({ args }: { args: Record<string, unknown> }) {
  const url = args.url as string;
  const title = (args.title as string) ?? 'Dashboard';
  const height = (args.height as number) ?? 480;
  const [expanded, setExpanded] = useState(true);

  if (!url) return null;

  return (
    <div className="rounded-xl border border-gray-700 bg-gray-900 overflow-hidden">
      <div className="flex items-center justify-between px-3 py-2 bg-gray-800 border-b border-gray-700">
        <div className="flex items-center gap-2">
          <div className="flex gap-1">
            <div className="w-2.5 h-2.5 rounded-full bg-red-500/70" />
            <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/70" />
            <div className="w-2.5 h-2.5 rounded-full bg-green-500/70" />
          </div>
          <span className="text-xs text-gray-400 font-medium ml-1">{title}</span>
        </div>
        <div className="flex items-center gap-2">
          <a
            href={url}
            target="_blank"
            rel="noreferrer"
            className="text-xs text-gray-500 hover:text-gray-300 transition-colors"
            title="Open in new tab"
          >
            <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
            </svg>
          </a>
          <button
            onClick={() => setExpanded(e => !e)}
            className="text-xs text-gray-500 hover:text-gray-300 transition-colors"
          >
            {expanded ? '▲' : '▼'}
          </button>
        </div>
      </div>
      {expanded && (
        <iframe
          src={url}
          width="100%"
          height={height}
          className="border-0 block"
          title={title}
          sandbox="allow-scripts allow-same-origin"
        />
      )}
    </div>
  );
}

// ── Tool renderer registry ────────────────────────────────────────────────────

const TOOL_RENDERERS: Record<string, React.ComponentType<{ args: Record<string, unknown> }>> = {
  renderRuleList:        RuleListWidget,
  renderRuleReview:      RuleReviewWidget,
  renderCoverageMap:     CoverageMapWidget,
  renderDuplicateGroups: DuplicateGroupsWidget,
  renderStats:           StatsWidget,
  renderAttackGraph:     AttackGraphWidget,
  renderDashboard:       DashboardWidget,
};

function ToolCallRenderer({ call }: { call: ToolCallEvent }) {
  const Widget = TOOL_RENDERERS[call.name];
  if (!Widget) return null;
  return <Widget args={call.args} />;
}

// ── Message components ────────────────────────────────────────────────────────

function UserBubble({ content }: { content: string }) {
  return (
    <div className="flex justify-end">
      <div className="max-w-[75%] bg-gray-900 text-white rounded-2xl rounded-tr-sm px-4 py-2.5 text-sm leading-relaxed">
        {content}
      </div>
    </div>
  );
}

function ThinkingDots() {
  return (
    <span className="inline-flex gap-1 items-center">
      {[0, 1, 2].map(i => (
        <span
          key={i}
          className="w-1.5 h-1.5 bg-gray-400 rounded-full animate-bounce"
          style={{ animationDelay: `${i * 0.15}s`, animationDuration: '0.9s' }}
        />
      ))}
    </span>
  );
}

function AssistantBubble({ msg, isStreaming }: { msg: ChatMsg; isStreaming: boolean }) {
  const hasContent = msg.content || msg.toolCalls.length > 0 || msg.thinkingSteps.length > 0;

  return (
    <div className="flex gap-3 items-start">
      {/* Avatar */}
      <div className="flex-shrink-0 w-7 h-7 rounded-full bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-white text-xs font-bold mt-0.5">
        A
      </div>

      <div className="flex-1 min-w-0 space-y-3">
        {/* Thinking steps */}
        {msg.thinkingSteps.length > 0 && (
          <div className="space-y-1">
            {msg.thinkingSteps.map((step, i) => {
              const isLast = i === msg.thinkingSteps.length - 1;
              return (
                <div key={i} className="flex items-center gap-2 text-xs text-gray-400">
                  <span className={`w-1 h-1 rounded-full flex-shrink-0 ${isLast && isStreaming ? 'bg-blue-400 animate-pulse' : 'bg-gray-300'}`} />
                  <span>{step}</span>
                  {isLast && isStreaming && !msg.content && msg.toolCalls.length === 0 && <ThinkingDots />}
                </div>
              );
            })}
          </div>
        )}

        {/* Streaming placeholder */}
        {!hasContent && isStreaming && (
          <div className="flex items-center gap-2 text-xs text-gray-400">
            <ThinkingDots />
          </div>
        )}

        {/* Tool call widgets */}
        {msg.toolCalls.map((tc, i) => (
          <ToolCallRenderer key={i} call={tc} />
        ))}

        {/* Text content */}
        {msg.content && (
          <p className="text-sm text-gray-700 leading-relaxed">{msg.content}</p>
        )}
      </div>
    </div>
  );
}

// ── Starter prompts ───────────────────────────────────────────────────────────

const BASE_PROMPTS = [
  { icon: '📊', text: 'Show me an overview of the rule library' },
  { icon: '🔍', text: 'Find all high-severity detection rules' },
  { icon: '🗺', text: 'What are our MITRE coverage gaps?' },
  { icon: '⊞', text: 'Are there any duplicate rules?' },
  { icon: '⚡', text: 'Review the WMI lateral movement rule' },
];

// ── Main ChatPage ─────────────────────────────────────────────────────────────

interface LogFile { name: string; eventCount: number; events: Record<string, unknown>[]; }

export default function ChatPage() {
  const [logFile, setLogFile] = useState<LogFile | null>(null);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleFileUpload = useCallback((file: File) => {
    const reader = new FileReader();
    reader.onload = (e) => {
      try {
        const text = e.target?.result as string;
        let events: Record<string, unknown>[] = [];

        // Support CloudTrail JSON format (Records array) or JSONL
        if (text.trimStart().startsWith('{') || text.trimStart().startsWith('[')) {
          const parsed = JSON.parse(text);
          if (Array.isArray(parsed)) {
            events = parsed;
          } else if (parsed.Records && Array.isArray(parsed.Records)) {
            events = parsed.Records;
          } else {
            events = [parsed];
          }
        } else {
          // JSONL — one JSON object per line
          events = text.split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
        }

        const trimmed = events.slice(0, MAX_CLOUDTRAIL_EVENTS);
        setLogFile({ name: file.name, eventCount: events.length, events: trimmed });
      } catch {
        alert('Could not parse the log file. Please upload a valid CloudTrail JSON or JSONL file.');
      }
    };
    reader.readAsText(file);
  }, []);

  const [messages, setMessages] = useState<ChatMsg[]>(() => {
    try {
      const saved = sessionStorage.getItem(STORAGE_KEY);
      return saved ? (JSON.parse(saved) as ChatMsg[]) : [];
    } catch {
      return [];
    }
  });
  const [input, setInput] = useState('');
  const [streaming, setStreaming] = useState(false);
  const bottomRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLTextAreaElement>(null);
  // Ref keeps logFile always current inside the memoised send callback
  const logFileRef = useRef<LogFile | null>(null);
  useEffect(() => { logFileRef.current = logFile; }, [logFile]);

  // Persist conversation across SPA navigation
  useEffect(() => {
    if (messages.length === 0) return;
    try {
      // Strip large raw_content / suggested rewrites before saving to stay within quota
      const slim = messages.slice(-40).map(m => ({
        ...m,
        toolCalls: m.toolCalls.map(tc => {
          if (tc.name !== 'renderRuleReview') return tc;
          const manifest = tc.args.manifest as ReviewManifest | undefined;
          if (!manifest) return tc;
          return {
            ...tc,
            args: {
              manifest: {
                ...manifest,
                raw_content: '',
                suggested_rewrite: { available: false, explanation: '', improved: '' },
              },
            },
          };
        }),
      }));
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(slim));
    } catch {
      // Storage quota exceeded — clear old history and retry once
      sessionStorage.removeItem(STORAGE_KEY);
    }
  }, [messages]);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages]);

  const clearConversation = () => {
    sessionStorage.removeItem(STORAGE_KEY);
    setMessages([]);
  };

  const send = useCallback(async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || streaming) return;

    setInput('');

    const userMsg: ChatMsg = { id: uid(), role: 'user', content: trimmed, thinkingSteps: [], toolCalls: [] };
    const assistantId = uid();
    const assistantMsg: ChatMsg = { id: assistantId, role: 'assistant', content: '', thinkingSteps: [], toolCalls: [] };

    setMessages(prev => [...prev, userMsg, assistantMsg]);
    setStreaming(true);

    try {
      const history = messages.slice(-12).map(m => ({ role: m.role, content: m.content }));

      const response = await fetch('/api/v1/chat/', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: trimmed,
          history,
          cloudtrail_events: logFileRef.current?.events ?? [],
        }),
      });

      if (!response.ok || !response.body) {
        throw new Error(`Request failed: ${response.status}`);
      }

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split('\n\n');
        buffer = lines.pop() ?? '';

        for (const line of lines) {
          if (!line.startsWith('data: ')) continue;
          const raw = line.slice(6).trim();
          if (!raw) continue;

          let event: { type: string; content?: string; name?: string; args?: Record<string, unknown> };
          try { event = JSON.parse(raw); } catch { continue; }

          if (event.type === 'done') break;

          setMessages(prev => prev.map(m => {
            if (m.id !== assistantId) return m;
            if (event.type === 'thinking' && event.content) {
              return { ...m, thinkingSteps: [...m.thinkingSteps, event.content] };
            }
            if (event.type === 'text' && event.content) {
              return { ...m, content: m.content + event.content };
            }
            if (event.type === 'tool_call' && event.name) {
              return { ...m, toolCalls: [...m.toolCalls, { name: event.name, args: event.args ?? {} }] };
            }
            if (event.type === 'error' && event.content) {
              return { ...m, content: `Error: ${event.content}` };
            }
            return m;
          }));
        }
      }
    } catch (err) {
      setMessages(prev => prev.map(m =>
        m.id === assistantId
          ? { ...m, content: `Something went wrong: ${err instanceof Error ? err.message : String(err)}` }
          : m
      ));
    } finally {
      setStreaming(false);
      setTimeout(() => inputRef.current?.focus(), 50);
    }
  }, [messages, streaming]);

  // Listen for postMessage events from dashboard iframes (recommendation buttons)
  useEffect(() => {
    const handler = (event: MessageEvent) => {
      if (event.data?.type === 'angetic_chat_query' && typeof event.data.message === 'string') {
        send(event.data.message);
      }
    };
    window.addEventListener('message', handler);
    return () => window.removeEventListener('message', handler);
  }, [send]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      send(input);
    }
  };

  const isEmpty = messages.length === 0;

  return (
    <div className="flex flex-col" style={{ height: 'calc(100vh - 56px)' }}>
      {/* Message thread */}
      <div className="flex-1 overflow-y-auto">
        {isEmpty ? (
          /* Welcome / empty state */
          <div className="flex flex-col items-center justify-center h-full px-4 pb-8">
            <div className="w-14 h-14 rounded-2xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-white text-2xl mb-5 shadow-lg">
              A
            </div>
            <h1 className="text-2xl font-bold text-gray-900 mb-2">Angetic.sec Agent</h1>
            <p className="text-gray-500 text-sm text-center max-w-md mb-8 leading-relaxed">
              Ask me to review rules, find coverage gaps, detect duplicates, or visualise an attack chain.
              Upload CloudTrail logs with the <span className="font-mono bg-gray-100 px-1 rounded">📎</span> button, then ask me to analyse them.
            </p>
            <div className="grid grid-cols-2 gap-2 w-full max-w-lg">
              {BASE_PROMPTS.map(p => (
                <button
                  key={p.text}
                  onClick={() => send(p.text)}
                  className="flex items-center gap-2.5 text-left px-3.5 py-2.5 rounded-xl border border-gray-200 bg-white hover:border-blue-300 hover:bg-blue-50 transition-colors text-sm text-gray-700"
                >
                  <span className="text-base">{p.icon}</span>
                  <span className="leading-tight">{p.text}</span>
                </button>
              ))}
              {/* CloudTrail prompt — only active when a file is loaded */}
              {logFile ? (
                <button
                  onClick={() => send('Analyse the uploaded CloudTrail logs')}
                  className="flex items-center gap-2.5 text-left px-3.5 py-2.5 rounded-xl border border-blue-300 bg-blue-50 hover:bg-blue-100 transition-colors text-sm text-blue-700 col-span-2"
                >
                  <span className="text-base">☁️</span>
                  <span className="leading-tight font-medium">Analyse {logFile.name} ({logFile.eventCount} events)</span>
                </button>
              ) : (
                <button
                  onClick={() => fileInputRef.current?.click()}
                  className="flex items-center gap-2.5 text-left px-3.5 py-2.5 rounded-xl border border-dashed border-gray-300 bg-white hover:border-blue-300 hover:bg-blue-50 transition-colors text-sm text-gray-400 col-span-2"
                >
                  <span className="text-base">📎</span>
                  <span className="leading-tight">Upload CloudTrail logs to visualise an attack chain</span>
                </button>
              )}
            </div>
          </div>
        ) : (
          <div className="max-w-3xl mx-auto px-4 py-6 space-y-6">
            {messages.map(msg =>
              msg.role === 'user' ? (
                <UserBubble key={msg.id} content={msg.content} />
              ) : (
                <AssistantBubble key={msg.id} msg={msg} isStreaming={streaming && msg.id === messages[messages.length - 1]?.id} />
              )
            )}
            <div ref={bottomRef} />
          </div>
        )}
      </div>

      {/* Input bar */}
      <div className="border-t border-gray-200 bg-white px-4 py-3">
        {/* Top row: log chip + new conversation */}
        <div className="max-w-3xl mx-auto flex items-center justify-between mb-2 min-h-[20px]">
          <div>
            {logFile && (
              <div className="flex items-center gap-1.5 text-xs bg-blue-50 border border-blue-200 text-blue-700 px-2.5 py-1 rounded-full">
                <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                  <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M9 12h6m-6 4h6m2 5H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
                </svg>
                <span className="font-medium truncate max-w-[180px]">{logFile.name}</span>
                <span className="text-blue-400">·</span>
                <span>{Math.min(logFile.eventCount, MAX_CLOUDTRAIL_EVENTS)} events loaded</span>
                <button onClick={() => setLogFile(null)} className="ml-1 text-blue-400 hover:text-blue-700">✕</button>
              </div>
            )}
          </div>
          {!isEmpty && (
            <button
              onClick={clearConversation}
              disabled={streaming}
              className="text-xs text-gray-400 hover:text-gray-600 transition-colors disabled:opacity-40 flex items-center gap-1"
            >
              <svg className="w-3 h-3" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 4v16m8-8H4" />
              </svg>
              New conversation
            </button>
          )}
        </div>

        <div className="max-w-3xl mx-auto flex items-end gap-2">
          {/* Hidden file input */}
          <input
            ref={fileInputRef}
            type="file"
            accept=".json,.jsonl,.log"
            className="hidden"
            onChange={e => { const f = e.target.files?.[0]; if (f) handleFileUpload(f); e.target.value = ''; }}
          />
          {/* Upload button */}
          <button
            onClick={() => fileInputRef.current?.click()}
            disabled={streaming}
            title="Upload CloudTrail logs"
            className={`flex-shrink-0 w-9 h-9 rounded-xl border flex items-center justify-center transition-colors disabled:opacity-40 ${logFile ? 'border-blue-300 bg-blue-50 text-blue-600' : 'border-gray-200 text-gray-400 hover:border-gray-300 hover:text-gray-600'}`}
          >
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15.172 7l-6.586 6.586a2 2 0 102.828 2.828l6.414-6.586a4 4 0 00-5.656-5.656l-6.415 6.585a6 6 0 108.486 8.486L20.5 13" />
            </svg>
          </button>
        </div>
        <div className="max-w-3xl mx-auto flex items-end gap-3 mt-2">
          <div className="flex-1 relative">
            <textarea
              ref={inputRef}
              value={input}
              onChange={e => setInput(e.target.value)}
              onKeyDown={handleKeyDown}
              placeholder="Ask about your detection rules…"
              rows={1}
              disabled={streaming}
              className="w-full resize-none rounded-xl border border-gray-300 px-4 py-2.5 pr-12 text-sm text-gray-900 placeholder-gray-400 focus:outline-none focus:border-blue-400 focus:ring-2 focus:ring-blue-100 disabled:opacity-50 transition-colors"
              style={{ maxHeight: 120, overflowY: 'auto' }}
              onInput={e => {
                const el = e.currentTarget;
                el.style.height = 'auto';
                el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
              }}
            />
          </div>
          <button
            onClick={() => send(input)}
            disabled={!input.trim() || streaming}
            className="flex-shrink-0 w-9 h-9 rounded-xl bg-gray-900 text-white flex items-center justify-center hover:bg-gray-700 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
          >
            {streaming ? (
              <span className="w-3.5 h-3.5 border-2 border-white/30 border-t-white rounded-full animate-spin" />
            ) : (
              <svg className="w-4 h-4 rotate-90" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 19l9 2-9-18-9 18 9-2zm0 0v-8" />
              </svg>
            )}
          </button>
        </div>
        {!isEmpty && (
          <p className="text-center text-xs text-gray-300 mt-2">Enter to send · Shift+Enter for new line</p>
        )}
      </div>
    </div>
  );
}
