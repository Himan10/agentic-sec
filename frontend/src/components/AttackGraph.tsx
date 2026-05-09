import { useState, useRef, useCallback } from 'react';

// ── Types ─────────────────────────────────────────────────────────────────────

export interface GraphNode {
  id: string;
  phase: string;
  label: string;
  event_name: string;
  timestamp: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  actor: string;
  source_ip: string | null;
  region: string;
  summary: string;
  risk_indicators: string[];
  mitre_technique: string | null;
  raw_event: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
}

export interface AttackGraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  attack_summary: string;
  attack_techniques: string[];
  risk_score: number;
  attacker_goal: string;
  timeline_start: string;
  timeline_end: string;
}

// ── Layout constants ──────────────────────────────────────────────────────────

const NODE_W = 176;
const NODE_H = 64;
const COL_GAP = 80;   // horizontal space between columns
const ROW_GAP = 24;   // vertical space between nodes in same column
const PAD = 48;

const PHASE_ORDER = [
  'initial_access',
  'discovery',
  'privilege_escalation',
  'lateral_movement',
  'collection',
  'persistence',
  'exfiltration',
  'impact',
];

const PHASE_META: Record<string, { label: string; color: string; bg: string; border: string; icon: string }> = {
  initial_access:      { label: 'Initial Access',      icon: '🚪', color: 'text-red-700',    bg: 'bg-red-50',     border: 'border-red-300' },
  discovery:           { label: 'Discovery',            icon: '🔍', color: 'text-orange-700', bg: 'bg-orange-50',  border: 'border-orange-300' },
  privilege_escalation:{ label: 'Privilege Escalation', icon: '⬆', color: 'text-yellow-700', bg: 'bg-yellow-50',  border: 'border-yellow-300' },
  lateral_movement:    { label: 'Lateral Movement',     icon: '↔', color: 'text-purple-700', bg: 'bg-purple-50',  border: 'border-purple-300' },
  collection:          { label: 'Collection',           icon: '📦', color: 'text-blue-700',   bg: 'bg-blue-50',    border: 'border-blue-300' },
  persistence:         { label: 'Persistence',          icon: '⚓', color: 'text-indigo-700', bg: 'bg-indigo-50',  border: 'border-indigo-300' },
  exfiltration:        { label: 'Exfiltration',         icon: '📤', color: 'text-pink-700',   bg: 'bg-pink-50',    border: 'border-pink-300' },
  impact:              { label: 'Impact',               icon: '💥', color: 'text-gray-900',   bg: 'bg-gray-100',   border: 'border-gray-400' },
};

const SEV_RING: Record<string, string> = {
  critical: 'ring-2 ring-red-500',
  high:     'ring-2 ring-orange-400',
  medium:   'ring-1 ring-yellow-300',
  low:      '',
};

const SEV_DOT: Record<string, string> = {
  critical: 'bg-red-500',
  high:     'bg-orange-400',
  medium:   'bg-yellow-400',
  low:      'bg-gray-300',
};

// ── Layout computation ────────────────────────────────────────────────────────

interface LayoutNode extends GraphNode {
  x: number;
  y: number;
}

function computeLayout(nodes: GraphNode[]): { layout: LayoutNode[]; svgW: number; svgH: number } {
  // Group nodes by phase, preserving PHASE_ORDER
  const byPhase: Record<string, GraphNode[]> = {};
  nodes.forEach(n => {
    const ph = PHASE_ORDER.includes(n.phase) ? n.phase : 'discovery';
    (byPhase[ph] = byPhase[ph] ?? []).push(n);
  });

  const activeCols = PHASE_ORDER.filter(p => byPhase[p]?.length);
  const colX: Record<string, number> = {};
  activeCols.forEach((p, i) => { colX[p] = PAD + i * (NODE_W + COL_GAP); });

  const colRowCount: Record<string, number> = {};
  const layout: LayoutNode[] = nodes.map(n => {
    const ph = PHASE_ORDER.includes(n.phase) ? n.phase : 'discovery';
    const row = colRowCount[ph] ?? 0;
    colRowCount[ph] = row + 1;
    return { ...n, x: colX[ph] ?? PAD, y: PAD + row * (NODE_H + ROW_GAP) };
  });

  const maxRow = Math.max(...Object.values(colRowCount), 1);
  const svgW = PAD + activeCols.length * (NODE_W + COL_GAP) + PAD;
  const svgH = PAD + maxRow * (NODE_H + ROW_GAP) + PAD;

  return { layout, svgW, svgH };
}

// ── Edge path ─────────────────────────────────────────────────────────────────

function edgePath(src: LayoutNode, tgt: LayoutNode): string {
  const x1 = src.x + NODE_W;
  const y1 = src.y + NODE_H / 2;
  const x2 = tgt.x;
  const y2 = tgt.y + NODE_H / 2;
  const cx = (x1 + x2) / 2;
  return `M${x1},${y1} C${cx},${y1} ${cx},${y2} ${x2},${y2}`;
}

// ── Node detail panel ─────────────────────────────────────────────────────────

function NodeDetail({ node, onClose }: { node: GraphNode; onClose: () => void }) {
  const meta = PHASE_META[node.phase] ?? PHASE_META.discovery;
  const [showRaw, setShowRaw] = useState(false);

  const fmt = (ts: string) => {
    try { return new Date(ts).toLocaleString(); } catch { return ts; }
  };

  return (
    <div className="absolute top-0 right-0 h-full w-80 bg-white border-l border-gray-200 shadow-xl flex flex-col z-10 overflow-hidden">
      {/* Header */}
      <div className={`px-4 py-3 ${meta.bg} border-b ${meta.border}`}>
        <div className="flex items-start justify-between gap-2">
          <div>
            <div className="flex items-center gap-2 mb-0.5">
              <span className="text-base">{meta.icon}</span>
              <span className={`text-xs font-semibold uppercase tracking-wider ${meta.color}`}>{meta.label}</span>
            </div>
            <p className="font-semibold text-gray-900 text-sm leading-tight">{node.label}</p>
          </div>
          <button onClick={onClose} className="text-gray-400 hover:text-gray-600 flex-shrink-0 mt-0.5">
            <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24">
              <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M6 18L18 6M6 6l12 12" />
            </svg>
          </button>
        </div>
        {/* Severity dot */}
        <div className="flex items-center gap-1.5 mt-2">
          <span className={`w-2 h-2 rounded-full ${SEV_DOT[node.severity]}`} />
          <span className="text-xs text-gray-500 capitalize">{node.severity} severity</span>
        </div>
      </div>

      {/* Body */}
      <div className="flex-1 overflow-y-auto p-4 space-y-4 text-sm">
        {/* Summary */}
        <div>
          <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1">What happened</p>
          <p className="text-gray-700 leading-relaxed">{node.summary}</p>
        </div>

        {/* Key fields */}
        <div className="space-y-2">
          {[
            { label: 'Event', value: node.event_name },
            { label: 'Time', value: fmt(node.timestamp) },
            { label: 'Actor', value: node.actor },
            { label: 'Source IP', value: node.source_ip ?? '—' },
            { label: 'Region', value: node.region || '—' },
            { label: 'MITRE', value: node.mitre_technique ?? '—' },
          ].map(({ label, value }) => (
            <div key={label} className="flex gap-2">
              <span className="text-xs text-gray-400 w-16 flex-shrink-0 pt-0.5">{label}</span>
              <span className="text-xs text-gray-800 font-mono break-all">{value}</span>
            </div>
          ))}
        </div>

        {/* Risk indicators */}
        {node.risk_indicators.length > 0 && (
          <div>
            <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1">Risk Indicators</p>
            <ul className="space-y-1">
              {node.risk_indicators.map((r, i) => (
                <li key={i} className="flex items-start gap-1.5 text-xs text-orange-700">
                  <span className="mt-0.5 flex-shrink-0">⚠</span> {r}
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Raw event */}
        <div>
          <button
            onClick={() => setShowRaw(v => !v)}
            className="text-xs text-gray-400 hover:text-gray-600 flex items-center gap-1"
          >
            <span>{showRaw ? '▼' : '▶'}</span> Raw Event
          </button>
          {showRaw && (
            <pre className="mt-2 text-xs bg-gray-950 text-green-300 rounded-lg p-3 overflow-auto max-h-64 font-mono leading-relaxed">
              {JSON.stringify(node.raw_event, null, 2)}
            </pre>
          )}
        </div>
      </div>
    </div>
  );
}

// ── Main component ────────────────────────────────────────────────────────────

export default function AttackGraph({ graph }: { graph: AttackGraphData }) {
  const [selected, setSelected] = useState<GraphNode | null>(null);
  const [scale, setScale] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const isDragging = useRef(false);
  const lastPos = useRef({ x: 0, y: 0 });
  const containerRef = useRef<HTMLDivElement>(null);

  const { layout, svgW, svgH } = computeLayout(graph.nodes);
  const nodeMap = Object.fromEntries(layout.map(n => [n.id, n]));

  // Pan handlers
  const onMouseDown = useCallback((e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest('.graph-node')) return;
    isDragging.current = true;
    lastPos.current = { x: e.clientX, y: e.clientY };
  }, []);

  const onMouseMove = useCallback((e: React.MouseEvent) => {
    if (!isDragging.current) return;
    const dx = e.clientX - lastPos.current.x;
    const dy = e.clientY - lastPos.current.y;
    lastPos.current = { x: e.clientX, y: e.clientY };
    setPan(p => ({ x: p.x + dx, y: p.y + dy }));
  }, []);

  const onMouseUp = useCallback(() => { isDragging.current = false; }, []);

  const onWheel = useCallback((e: React.WheelEvent) => {
    e.preventDefault();
    setScale(s => Math.min(2, Math.max(0.3, s - e.deltaY * 0.001)));
  }, []);

  // Reset zoom
  const resetView = () => { setScale(1); setPan({ x: 0, y: 0 }); };

  const riskColor = graph.risk_score >= 80 ? 'text-red-600' : graph.risk_score >= 50 ? 'text-orange-500' : 'text-yellow-600';

  if (graph.nodes.length === 0) {
    return (
      <div className="rounded-xl border border-gray-200 bg-white p-8 text-center">
        <p className="text-gray-400 text-sm">No attack chain extracted from the provided logs.</p>
        <p className="text-gray-300 text-xs mt-1">{graph.attack_summary}</p>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-gray-200 bg-white overflow-hidden">
      {/* Header bar */}
      <div className="flex items-center justify-between px-4 py-2.5 border-b border-gray-100 bg-gray-50 flex-wrap gap-2">
        <div className="flex items-center gap-3">
          <span className="text-xs font-semibold text-gray-500 uppercase tracking-wider">Attack Chain</span>
          <span className="text-xs text-gray-400">{graph.nodes.length} events</span>
          <span className="text-xs text-gray-400">·</span>
          <span className={`text-xs font-bold ${riskColor}`}>Risk {graph.risk_score}/100</span>
          {graph.attacker_goal !== 'Unknown' && (
            <>
              <span className="text-xs text-gray-400">·</span>
              <span className="text-xs text-gray-600">{graph.attacker_goal}</span>
            </>
          )}
        </div>
        <div className="flex items-center gap-2">
          {graph.attack_techniques.map(t => (
            <span key={t} className="text-xs bg-blue-50 border border-blue-100 text-blue-600 px-2 py-0.5 rounded font-mono">{t}</span>
          ))}
          <button onClick={resetView} className="text-xs text-gray-400 hover:text-gray-600 px-2 py-0.5 border border-gray-200 rounded ml-1">
            Reset view
          </button>
        </div>
      </div>

      {/* Graph canvas */}
      <div className="relative" style={{ height: Math.min(Math.max(svgH * scale + 60, 280), 480) }}>
        <div
          ref={containerRef}
          className="w-full h-full overflow-hidden cursor-grab active:cursor-grabbing select-none"
          onMouseDown={onMouseDown}
          onMouseMove={onMouseMove}
          onMouseUp={onMouseUp}
          onMouseLeave={onMouseUp}
          onWheel={onWheel}
        >
          <svg
            width={svgW}
            height={svgH}
            style={{ transform: `translate(${pan.x}px, ${pan.y}px) scale(${scale})`, transformOrigin: '0 0', transition: isDragging.current ? 'none' : 'transform 0.05s' }}
          >
            {/* Arrow marker */}
            <defs>
              <marker id="arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
                <path d="M0,0 L0,6 L8,3 z" fill="#9ca3af" />
              </marker>
            </defs>

            {/* Phase column labels */}
            {PHASE_ORDER.filter(p => layout.some(n => (PHASE_ORDER.includes(n.phase) ? n.phase : 'discovery') === p)).map(ph => {
              const first = layout.find(n => (PHASE_ORDER.includes(n.phase) ? n.phase : 'discovery') === ph);
              if (!first) return null;
              const meta = PHASE_META[ph] ?? PHASE_META.discovery;
              return (
                <text key={ph} x={first.x + NODE_W / 2} y={PAD / 2} textAnchor="middle" className="fill-gray-400" fontSize={10} fontWeight="600">
                  {meta.icon} {meta.label.toUpperCase()}
                </text>
              );
            })}

            {/* Edges */}
            {graph.edges.map(e => {
              const src = nodeMap[e.source];
              const tgt = nodeMap[e.target];
              if (!src || !tgt) return null;
              return (
                <g key={e.id}>
                  <path
                    d={edgePath(src, tgt)}
                    fill="none"
                    stroke="#9ca3af"
                    strokeWidth={1.5}
                    markerEnd="url(#arrow)"
                  />
                </g>
              );
            })}

            {/* Nodes */}
            {layout.map(node => {
              const meta = PHASE_META[node.phase] ?? PHASE_META.discovery;
              const isSelected = selected?.id === node.id;
              return (
                <foreignObject key={node.id} x={node.x} y={node.y} width={NODE_W} height={NODE_H}>
                  <div
                    className={`graph-node h-full rounded-lg border-2 ${meta.border} ${meta.bg} px-3 py-2 cursor-pointer select-none transition-shadow ${isSelected ? 'shadow-lg shadow-blue-100 ring-2 ring-blue-400' : 'hover:shadow-md'} ${SEV_RING[node.severity] ?? ''}`}
                    onClick={() => setSelected(isSelected ? null : node)}
                  >
                    <div className="flex items-center gap-1.5 mb-1">
                      <span className={`w-2 h-2 rounded-full flex-shrink-0 ${SEV_DOT[node.severity]}`} />
                      <span className={`text-xs font-semibold truncate ${meta.color}`}>{node.label}</span>
                    </div>
                    <p className="text-xs text-gray-500 font-mono truncate">{node.event_name}</p>
                    {node.timestamp && (
                      <p className="text-xs text-gray-400 truncate mt-0.5">
                        {new Date(node.timestamp).toLocaleTimeString()}
                      </p>
                    )}
                  </div>
                </foreignObject>
              );
            })}
          </svg>
        </div>

        {/* Node detail panel */}
        {selected && (
          <NodeDetail node={selected} onClose={() => setSelected(null)} />
        )}

        {/* Zoom hint */}
        <div className="absolute bottom-2 left-2 text-xs text-gray-300 pointer-events-none">
          Scroll to zoom · Drag to pan · Click node for details
        </div>
      </div>

      {/* Attack summary */}
      {graph.attack_summary && (
        <div className="px-4 py-3 border-t border-gray-100 bg-gray-50">
          <p className="text-xs font-semibold text-gray-400 uppercase tracking-wider mb-1">Attack Summary</p>
          <p className="text-sm text-gray-700 leading-relaxed">{graph.attack_summary}</p>
        </div>
      )}
    </div>
  );
}
