/**
 * The pipeline as a diagram: the run's input, then each stage in order, with
 * a connector from the stage it reads. Every card also says what it reads,
 * so the connectors are never the only way to know.
 */
import type { ReactNode } from "react";

import { Badge } from "@/components/ui/surface";
import { statusOf } from "@/lib/ai";
import { cn } from "@/lib/format";
import { INPUT, STEP_STATUS, stageSummary } from "@/lib/workflows";

export interface DiagramStage {
  key: string;
  type: string;
  source: string;
  label?: string;
  params: Record<string, unknown>;
}

const NODE = 64;
const GAP = 28;
const GUTTER = 52;

export function PipelineDiagram({
  stages,
  typeLabels,
  selected,
  onSelect,
  status,
  footer,
}: {
  stages: DiagramStage[];
  typeLabels: Record<string, string>;
  selected?: string | null;
  onSelect?: (key: string) => void;
  /** Step status by stage key, on a run. */
  status?: Record<string, { status: string; attempt: number }>;
  footer?: ReactNode;
}) {
  const nodes = [INPUT, ...stages.map((stage) => stage.key)];
  const index = new Map(nodes.map((key, position) => [key, position]));
  const middle = (position: number) => position * (NODE + GAP) + NODE / 2;
  const height = nodes.length * (NODE + GAP) - GAP;
  const edges = stages
    .map((stage, position) => ({ from: index.get(stage.source), to: position + 1, key: stage.key }))
    .filter((edge): edge is { from: number; to: number; key: string } => edge.from !== undefined && edge.from < edge.to);

  return (
    <div>
      <div className="relative" style={{ height }}>
        <svg
          aria-hidden
          className="absolute left-0 top-0 overflow-visible text-line-strong"
          width={GUTTER}
          height={height}
        >
          <defs>
            <marker id="wf-arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="8" markerHeight="8" orient="auto">
              <path d="M0,0 L8,4 L0,8 z" fill="currentColor" />
            </marker>
          </defs>
          {edges.map((edge) => {
            const bend = Math.min(GUTTER - 6, 14 + 9 * (edge.to - edge.from));
            const y0 = middle(edge.from);
            const y1 = middle(edge.to);
            return (
              <path
                key={edge.key}
                d={`M ${GUTTER} ${y0} C ${GUTTER - bend} ${y0}, ${GUTTER - bend} ${y1}, ${GUTTER - 2} ${y1}`}
                fill="none"
                stroke="currentColor"
                strokeWidth={2}
                markerEnd="url(#wf-arrow)"
              />
            );
          })}
        </svg>
        {nodes.map((key, position) => {
          const stage = position === 0 ? null : stages[position - 1];
          const top = position * (NODE + GAP);
          const step = stage ? status?.[stage.key] : undefined;
          const state = step ? statusOf(STEP_STATUS, step.status) : null;
          const body = stage ? (
            <>
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs text-fg-subtle">{position}</span>
                <span className="truncate text-sm font-medium text-fg">{stage.key}</span>
                {stage.label && stage.label !== typeLabels[stage.type] ? (
                  <span className="truncate text-xs text-fg-muted">{stage.label}</span>
                ) : null}
                <Badge>{typeLabels[stage.type] ?? stage.type}</Badge>
                {state ? (
                  <Badge tone={state.tone}>
                    {state.label}
                    {step && step.attempt > 1 ? ` · attempt ${step.attempt}` : ""}
                  </Badge>
                ) : null}
              </div>
              <div className="truncate text-xs text-fg-muted">
                Reads {stage.source === INPUT ? "the run's input" : stage.source} · {stageSummary(stage)}
              </div>
            </>
          ) : (
            <>
              <div className="text-sm font-medium text-fg">Input</div>
              <div className="text-xs text-fg-muted">The indicators the run starts with</div>
            </>
          );
          const className = cn(
            "absolute right-0 flex flex-col justify-center gap-1 rounded-md border px-3 text-left",
            stage && selected === stage.key ? "border-accent bg-accent-soft" : "border-line bg-surface-2",
            stage && onSelect ? "hover:border-line-strong focus-visible:outline-2 focus-visible:outline-focus" : "",
          );
          const style = { top, height: NODE, left: GUTTER };
          return stage && onSelect ? (
            <button
              key={key}
              type="button"
              className={className}
              style={style}
              aria-pressed={selected === stage.key}
              aria-label={`Stage ${position}: ${stage.key}, ${typeLabels[stage.type] ?? stage.type}`}
              onClick={() => onSelect(stage.key)}
            >
              {body}
            </button>
          ) : (
            <div key={key} className={className} style={style}>
              {body}
            </div>
          );
        })}
      </div>
      {footer ? <div className="mt-3" style={{ marginLeft: GUTTER }}>{footer}</div> : null}
    </div>
  );
}
