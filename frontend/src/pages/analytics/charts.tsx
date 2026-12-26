/**
 * Two small charts drawn with SVG: daily stacked bars and ranked horizontal
 * bars. Colours come from the --c-series-* tokens (checked for colour-vision
 * deficiency in both themes); every chart has a table view or its values as
 * text, so nothing depends on colour alone.
 */
import { useEffect, useRef, useState } from "react";

import { cn } from "@/lib/format";

function useWidth<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    setWidth(element.clientWidth);
    if (typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver((entries) => setWidth(entries[0]?.contentRect.width ?? 0));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, width] as const;
}

/** A round step above the largest value, and three gridlines. */
function niceMax(value: number): number {
  if (value <= 4) return 4;
  const power = 10 ** Math.floor(Math.log10(value));
  for (const step of [1, 2, 2.5, 5, 10]) {
    if (step * power >= value) return step * power;
  }
  return 10 * power;
}

/** A bar whose top corners are rounded (the data end), anchored at the baseline. */
function topRounded(x: number, y: number, width: number, height: number, radius: number): string {
  const r = Math.max(0, Math.min(radius, width / 2, height));
  return `M${x},${y + height} V${y + r} Q${x},${y} ${x + r},${y} H${x + width - r} Q${x + width},${y} ${x + width},${y + r} V${y + height} Z`;
}

export interface StackSeries {
  key: string;
  label: string;
  color: string;
}

export interface StackRow {
  label: string;
  /** Shown in the tooltip under the series values. */
  extra?: string;
  values: Record<string, number>;
}

export function StackedBars({
  rows,
  series,
  height = 180,
  ariaLabel,
}: {
  rows: StackRow[];
  series: StackSeries[];
  height?: number;
  ariaLabel: string;
}) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const left = 36;
  const bottom = 20;
  const top = 8;
  const plot = Math.max(0, width - left - 4);
  const totals = rows.map((row) => series.reduce((sum, item) => sum + (row.values[item.key] ?? 0), 0));
  const max = niceMax(Math.max(0, ...totals));
  const column = rows.length ? plot / rows.length : 0;
  const bar = Math.max(2, Math.min(18, column * 0.62));
  const scale = (value: number) => ((height - top - bottom) * value) / max;
  const ticks = [0, max / 2, max];
  const labelled = new Set([0, Math.floor((rows.length - 1) / 2), rows.length - 1]);
  const active = hover !== null ? rows[hover] : null;

  return (
    <div ref={ref} className="relative" onMouseLeave={() => setHover(null)}>
      {width > 0 ? (
        <svg role="img" aria-label={ariaLabel} width={width} height={height} className="block">
          {ticks.map((tick) => {
            const y = height - bottom - scale(tick);
            return (
              <g key={tick}>
                <line x1={left} x2={width} y1={y} y2={y} stroke="var(--c-line)" strokeWidth={1} />
                <text x={left - 6} y={y + 3} textAnchor="end" className="fill-fg-subtle text-[10px]">
                  {Number.isInteger(tick) ? tick : tick.toFixed(1)}
                </text>
              </g>
            );
          })}
          {hover !== null ? (
            <line
              x1={left + column * (hover + 0.5)}
              x2={left + column * (hover + 0.5)}
              y1={top}
              y2={height - bottom}
              stroke="var(--c-line-strong)"
              strokeWidth={1}
            />
          ) : null}
          {rows.map((row, index) => {
            const x = left + column * index + (column - bar) / 2;
            let base = height - bottom;
            const parts = series.filter((item) => (row.values[item.key] ?? 0) > 0);
            return (
              <g key={row.label}>
                {parts.map((item, position) => {
                  const h = scale(row.values[item.key] ?? 0);
                  // A 2px gap of surface between stacked segments.
                  const gap = position > 0 ? 2 : 0;
                  const y = base - h;
                  const shape =
                    position === parts.length - 1 ? (
                      <path key={item.key} d={topRounded(x, y, bar, Math.max(0, h - gap), 4)} fill={item.color} />
                    ) : (
                      <rect key={item.key} x={x} y={y} width={bar} height={Math.max(0, h - gap)} fill={item.color} />
                    );
                  base = y;
                  return shape;
                })}
                {labelled.has(index) ? (
                  <text
                    x={left + column * (index + 0.5)}
                    y={height - 5}
                    textAnchor={index === 0 ? "start" : index === rows.length - 1 ? "end" : "middle"}
                    className="fill-fg-subtle text-[10px]"
                  >
                    {row.label}
                  </text>
                ) : null}
                {/* The hit target is the whole column, wider than the bar. */}
                <rect
                  x={left + column * index}
                  y={top}
                  width={column}
                  height={height - top - bottom}
                  fill="transparent"
                  onMouseEnter={() => setHover(index)}
                />
              </g>
            );
          })}
        </svg>
      ) : (
        <div style={{ height }} />
      )}
      {active && hover !== null ? (
        <div
          role="tooltip"
          className="pointer-events-none absolute top-0 z-10 min-w-36 rounded-md border border-line bg-surface px-2.5 py-2 text-xs shadow-lg"
          style={
            left + column * (hover + 0.5) > width / 2
              ? { right: width - (left + column * hover) + 6 }
              : { left: left + column * (hover + 1) + 6 }
          }
        >
          <div className="mb-1 font-medium text-fg">{active.label}</div>
          {series.map((item) => (
            <div key={item.key} className="flex items-center justify-between gap-3 text-fg-muted">
              <span className="flex items-center gap-1.5">
                <span aria-hidden className="inline-block size-2 rounded-sm" style={{ background: item.color }} />
                {item.label}
              </span>
              <span className="tabular-nums text-fg">{active.values[item.key] ?? 0}</span>
            </div>
          ))}
          {active.extra ? <div className="mt-1 text-fg-subtle">{active.extra}</div> : null}
        </div>
      ) : null}
    </div>
  );
}

export function Legend({ series }: { series: StackSeries[] }) {
  return (
    <ul className="flex flex-wrap gap-4 text-xs text-fg-muted">
      {series.map((item) => (
        <li key={item.key} className="flex items-center gap-1.5">
          <span aria-hidden className="inline-block size-2.5 rounded-sm" style={{ background: item.color }} />
          {item.label}
        </li>
      ))}
    </ul>
  );
}

/** Ranked bars with the label and the count as text beside each bar. */
export function RankedBars({
  items,
  empty,
  className,
}: {
  items: Array<{ key: string; label: string; count: number }>;
  empty: string;
  className?: string;
}) {
  if (items.length === 0) return <p className="text-sm text-fg-muted">{empty}</p>;
  const max = Math.max(...items.map((item) => item.count), 1);
  return (
    <ul className={cn("space-y-1.5", className)}>
      {items.map((item) => (
        <li key={item.key} className="grid grid-cols-[minmax(6rem,10rem)_1fr_3rem] items-center gap-2 text-xs" title={`${item.label}: ${item.count}`}>
          <span className="truncate text-fg-muted">{item.label}</span>
          <span className="h-2.5">
            <span
              className="block h-full rounded-r-[4px]"
              style={{ width: `${Math.max(1, (item.count / max) * 100)}%`, background: "var(--c-series-1)" }}
            />
          </span>
          <span className="text-right tabular-nums text-fg">{item.count}</span>
        </li>
      ))}
    </ul>
  );
}
