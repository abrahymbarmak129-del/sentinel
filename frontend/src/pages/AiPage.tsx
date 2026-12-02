import { Brain, Sparkles, Bot, Zap, CheckCircle, XCircle, Clock } from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { LoadingState, EmptyState } from '@/components/States';
import { CategoryBadge, SeverityBadge, ResponseStatusBadge } from '@/components/Badges';
import {
  useClassifications,
  useAiAnalyses,
  useAutomatedResponses,
  useSecurityEvents,
} from '@/hooks/useData';
import { categoryLabel, formatDateTime, responseLabel } from '@/lib/format';
import type { ResponseStatus } from '@/types';

export function AiPage() {
  const { data: events } = useSecurityEvents(50);
  const { data: classifications, loading: classLoading } = useClassifications(50);
  const { data: analyses, loading: analysesLoading } = useAiAnalyses(50);
  const { data: responses, loading: responsesLoading } = useAutomatedResponses(50);

  const eventMap = new Map(events.map((e) => [e.id, e]));

  const responseIcon = (status: ResponseStatus) => {
    switch (status) {
      case 'executed': return <CheckCircle size={14} className="text-success" />;
      case 'failed': return <XCircle size={14} className="text-error" />;
      case 'pending': return <Clock size={14} className="text-warning" />;
      case 'skipped': return <XCircle size={14} className="text-[#5a6a82]" />;
    }
  };

  return (
    <div className="space-y-6">
      <SectionHeader
        title="AI Analysis"
        description="AI model detection results, agent analysis, and automated response status"
        icon={<Brain size={20} />}
      />

      {/* AI pipeline status */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <PipelineCard
          icon={<Sparkles size={20} />}
          title="AI Model"
          subtitle="Threat Classification"
          count={classifications.length}
          color="#00d4ff"
          description="Machine learning model classifies security events into attack categories with confidence scores."
        />
        <PipelineCard
          icon={<Bot size={20} />}
          title="AI Agent"
          subtitle="Threat Assessment & Recommendations"
          count={analyses.length}
          color="#14b8a6"
          description="The agent evaluates classified threats, assesses risk, and recommends a security response action."
        />
        <PipelineCard
          icon={<Zap size={20} />}
          title="Automation Engine"
          subtitle="Response Execution"
          count={responses.length}
          color="#f59e0b"
          description="Executes recommended security actions such as IP blocking, session termination, and alerting."
        />
      </div>

      {/* Classifications */}
      <div className="card p-5">
        <div className="flex items-center gap-2 mb-4">
          <Sparkles size={16} className="text-primary" />
          <h3 className="text-sm font-semibold text-[#e6edf5]">AI Model — Detection Results</h3>
        </div>
        {classLoading ? (
          <LoadingState message="Loading classifications..." />
        ) : classifications.length === 0 ? (
          <EmptyState
            icon={<Sparkles size={24} />}
            title="No AI model detections yet"
            description="When the AI model component processes security events and sends classification results (predicted attack category + confidence score), they will appear here. This is an integration point — no data is fabricated."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border-subtle text-left">
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Event</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Predicted</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Confidence</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Model</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Time</th>
                </tr>
              </thead>
              <tbody>
                {classifications.map((c) => {
                  const event = eventMap.get(c.event_id);
                  return (
                    <tr key={c.id} className="border-b border-border-subtle hover:bg-white/5">
                      <td className="px-3 py-2 text-xs text-[#8b9bb4] max-w-[200px] truncate">
                        {event?.description || event?.target_resource || c.event_id.slice(0, 8)}
                      </td>
                      <td className="px-3 py-2"><CategoryBadge category={c.predicted_category} /></td>
                      <td className="px-3 py-2">
                        <ConfidenceBar score={c.confidence_score} />
                      </td>
                      <td className="px-3 py-2 text-xs font-mono text-[#5a6a82]">
                        {c.model_name ? `${c.model_name}${c.model_version ? ` v${c.model_version}` : ''}` : '—'}
                      </td>
                      <td className="px-3 py-2 text-xs text-[#5a6a82] font-mono whitespace-nowrap">
                        {formatDateTime(c.created_at)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Agent analyses + responses */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card p-5">
          <div className="flex items-center gap-2 mb-4">
            <Bot size={16} className="text-accent-teal" />
            <h3 className="text-sm font-semibold text-[#e6edf5]">AI Agent — Analyses & Recommendations</h3>
          </div>
          {analysesLoading ? (
            <LoadingState message="Loading..." />
          ) : analyses.length === 0 ? (
            <EmptyState
              icon={<Bot size={24} />}
              title="No agent analyses yet"
              description="The AI agent's threat assessments and recommended actions will appear here once it processes classified events."
            />
          ) : (
            <div className="flex flex-col gap-3 max-h-[500px] overflow-y-auto">
              {analyses.map((a) => {
                const event = eventMap.get(a.event_id);
                return (
                  <div key={a.id} className="p-3 rounded-lg bg-base/40 border border-border-subtle">
                    <div className="flex items-center justify-between mb-2">
                      <span className="text-xs text-[#8b9bb4] truncate flex-1">
                        {event?.description || a.event_id.slice(0, 8)}
                      </span>
                      {event && <SeverityBadge severity={event.severity} />}
                    </div>
                    {a.threat_assessment && (
                      <p className="text-sm text-[#e6edf5] mb-2">{a.threat_assessment}</p>
                    )}
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="badge bg-accent-teal/15 text-accent-teal border border-accent-teal/30">
                        Rec: {responseLabel(a.recommended_action)}
                      </span>
                      <ConfidenceBar score={a.confidence_score} compact />
                    </div>
                    {a.reasoning && (
                      <p className="text-xs text-[#5a6a82] mt-2 italic">{a.reasoning}</p>
                    )}
                    <p className="text-[10px] text-[#5a6a82] mt-2 font-mono">{formatDateTime(a.created_at)}</p>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        <div className="card p-5">
          <div className="flex items-center gap-2 mb-4">
            <Zap size={16} className="text-warning" />
            <h3 className="text-sm font-semibold text-[#e6edf5]">Automation Engine — Executed Responses</h3>
          </div>
          {responsesLoading ? (
            <LoadingState message="Loading..." />
          ) : responses.length === 0 ? (
            <EmptyState
              icon={<Zap size={24} />}
              title="No automated responses yet"
              description="Records of executed security actions (IP blocks, session terminations, alerts) will appear here once the automation engine processes agent recommendations."
            />
          ) : (
            <div className="flex flex-col gap-3 max-h-[500px] overflow-y-auto">
              {responses.map((r) => (
                <div key={r.id} className="p-3 rounded-lg bg-base/40 border border-border-subtle">
                  <div className="flex items-center justify-between mb-2">
                    <div className="flex items-center gap-2">
                      {responseIcon(r.status)}
                      <span className="text-sm font-medium text-[#e6edf5]">{responseLabel(r.response_type)}</span>
                    </div>
                    <ResponseStatusBadge status={r.status} />
                  </div>
                  {r.target && (
                    <p className="text-xs font-mono text-[#8b9bb4]">Target: {r.target}</p>
                  )}
                  <div className="flex items-center gap-2 mt-1 text-[10px] text-[#5a6a82]">
                    <span>by {r.executed_by}</span>
                    {r.executed_at && <span>• {formatDateTime(r.executed_at)}</span>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Integration note */}
      <div className="card p-5 border-primary/20">
        <div className="flex items-start gap-3">
          <Brain size={20} className="text-primary flex-shrink-0 mt-0.5" />
          <div>
            <h4 className="text-sm font-semibold text-[#e6edf5]">Integration Information</h4>
            <p className="text-xs text-[#8b9bb4] mt-1 leading-relaxed">
              This page displays real data received from the AI Model, AI Agent, and Automation Engine components.
              Each component writes to its dedicated database table via the documented API. No detection results,
              classifications, or responses are fabricated — empty states indicate that a component has not yet
              sent data. See the integration documentation for request/response formats.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
}

function PipelineCard({
  icon, title, subtitle, count, color, description,
}: { icon: React.ReactNode; title: string; subtitle: string; count: number; color: string; description: string }) {
  return (
    <div className="card p-5">
      <div className="flex items-start justify-between mb-3">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg" style={{ background: `${color}1a`, color }}>
            {icon}
          </div>
          <div>
            <h3 className="text-sm font-semibold text-[#e6edf5]">{title}</h3>
            <p className="text-[10px] text-[#5a6a82] uppercase tracking-wider">{subtitle}</p>
          </div>
        </div>
        <span className="text-2xl font-bold font-mono" style={{ color }}>{count}</span>
      </div>
      <p className="text-xs text-[#8b9bb4] leading-relaxed">{description}</p>
    </div>
  );
}

function ConfidenceBar({ score, compact }: { score: number; compact?: boolean }) {
  const pct = Math.round(score * 100);
  const color = pct >= 80 ? '#10b981' : pct >= 50 ? '#f59e0b' : '#ef4444';
  return (
    <div className="flex items-center gap-2">
      <div className={`bg-base rounded-full overflow-hidden ${compact ? 'w-16' : 'w-24'}`} style={{ height: compact ? 4 : 6 }}>
        <div className="h-full rounded-full transition-all" style={{ width: `${pct}%`, background: color }} />
      </div>
      <span className="text-xs font-mono" style={{ color }}>{pct}%</span>
    </div>
  );
}
