import { useState } from "react";
import { text } from "@/components/ConsoleCommon";
import { formatTrendBucket, number } from "@/lib/format";
import { translate } from "@/lib/i18n";
import type { Language, OverviewV2 } from "@/types";

const levels = ["critical", "high", "medium", "low"] as const;

export function AlertTrend({ points, language, range, onRangeChange }: {
  points: OverviewV2["trends"];
  language: Language;
  range: string;
  onRangeChange: (value: string) => void;
}) {
  const [hovered, setHovered] = useState<string>();
  const [pinned, setPinned] = useState<string>();
  const activeKey = hovered ?? pinned;
  const active = points.find((point) => point.bucket === activeKey);
  const peak = points.reduce((max, p) => Math.max(max, Number(p.total) || 0), 0);
  const step = Math.max(1, Math.ceil(peak / 4));
  const labels = {
    critical: text(language, "严重", "Critical"),
    high: text(language, "高危", "High"),
    medium: text(language, "中危", "Medium"),
    low: text(language, "低危", "Low"),
  };
  const bucketLabel = (bucket: string) =>
    formatTrendBucket(bucket, language, range === "24h" || bucket.includes("T"));
  const totals = levels.map((level) =>
    points.reduce((sum, p) => sum + (Number(p[level]) || 0), 0),
  );
  const stride = Math.max(1, Math.ceil(points.length / 6));

  return (
    <section className="lg-card lg-activity-chart">
      <div className="lg-card-head">
        <h2>{text(language, "告警趋势", "Alert trend")}</h2>
        <div className="lg-period" role="group" aria-label={text(language, "总览时间范围", "Overview time range")}>
          {["24h", "7d", "30d"].map((value) => (
            <button
              type="button"
              key={value}
              aria-pressed={value === range}
              onClick={() => {
                setPinned(undefined);
                setHovered(undefined);
                onRangeChange(value);
              }}
            >
              {value}
            </button>
          ))}
        </div>
      </div>
      {points.length ? (
        <div className="lg-chart-body">
          <div className="lg-chart-readout">
            <strong>{active ? `${bucketLabel(active.bucket)} · ${number(active.total)}` : text(language, "合计", "Total")}</strong>
            {levels.map((level, i) => (
              <span key={level}><i className={`lg-series-${level}`} />{labels[level]} <b>{number(active ? active[level] : totals[i])}</b></span>
            ))}
          </div>
          <div className="lg-chart-plot">
            {[0, 1, 2, 3, 4].map((tick) => (
              <div key={tick} className="lg-chart-tick" style={{ bottom: `${tick * 25}%` }} aria-hidden="true">
                <span>{number(tick * step)}</span>
              </div>
            ))}
            {/* Only render buckets returned by the panel; missing samples are not measured zeros. */}
            {points.map((point, index) => {
              const total = Number(point.total) || 0;
              const label = bucketLabel(point.bucket);
              const showLabel = index % stride === 0;
              const summary = levels.map((level) => `${labels[level]} ${Number(point[level]) || 0}`).join(" · ");
              const heightPct = total > 0 ? Math.min(100, (100 * total) / (step * 4)) : 0;
              const labelClasses = [
                index % (stride * 2) ? "lg-chart-minor" : "",
                points.length >= 6 && index === 0 ? "lg-chart-label-start" : "",
                points.length >= 6 && index === points.length - 1 ? "lg-chart-label-end" : "",
              ]
                .filter(Boolean)
                .join(" ");
              return (
                <button
                  type="button"
                  key={point.bucket}
                  className={`lg-chart-column${active === point ? " active" : ""}`}
                  aria-label={`${label}: ${total} · ${summary}`}
                  aria-pressed={pinned === point.bucket}
                  onFocus={() => setHovered(point.bucket)}
                  onBlur={() => setHovered(undefined)}
                  onPointerEnter={(e) => {
                    if (e.pointerType !== "touch") setHovered(point.bucket);
                  }}
                  onPointerLeave={(e) => {
                    if (e.pointerType !== "touch") setHovered(undefined);
                  }}
                  onClick={() => {
                    setPinned((cur) => {
                      const next = cur === point.bucket ? undefined : point.bucket;
                      if (!next) setHovered(undefined);
                      return next;
                    });
                  }}
                >
                  <span
                    className="lg-chart-stack"
                    style={{
                      height: `${heightPct}%`,
                      minHeight: total > 0 ? 3 : 0,
                    }}
                  >
                    {levels.map((level) => {
                      const count = Number(point[level]) || 0;
                      return count > 0 && (
                        <i key={level} className={`lg-series-${level}`} style={{ flex: count }} />
                      );
                    })}
                  </span>
                  {showLabel && <small className={labelClasses || undefined}>{label}</small>}
                </button>
              );
            })}
          </div>
        </div>
      ) : <div className="lg-empty">{translate(language, "noTrendData")}</div>}
    </section>
  );
}
