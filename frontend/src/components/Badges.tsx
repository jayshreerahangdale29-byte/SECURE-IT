import type { ReactNode } from "react";

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  const cls =
    s === "critical"
      ? "badge-critical"
      : s === "high"
        ? "badge-high"
        : s === "medium"
          ? "badge-medium"
          : "badge-low";
  return <span className={`badge ${cls}`}>{severity}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  const s = status.toLowerCase();
  const cls =
    s === "resolved" || s === "active"
      ? "badge-success"
      : s === "in_progress" || s === "mitigated"
        ? "badge-info"
        : s === "quarantined"
          ? "badge-high"
          : s === "open"
            ? "badge-critical"
            : "badge-neutral";
  return <span className={`badge ${cls}`}>{status.replace("_", " ")}</span>;
}

export function ExposureBadge({ exposure }: { exposure: string }) {
  if (exposure === "internet_facing") {
    return <span className="badge badge-critical">Internet-Facing</span>;
  }
  if (exposure === "isolated") {
    return <span className="badge badge-success">Isolated</span>;
  }
  return <span className="badge badge-neutral">Internal</span>;
}

export function RiskBar({ score }: { score: number }) {
  const color =
    score >= 80
      ? "#ef4444"
      : score >= 60
        ? "#f97316"
        : score >= 35
          ? "#f59e0b"
          : "#10b981";
  return (
    <div className="risk-bar-wrap">
      <div className="risk-bar-track">
        <div
          className="risk-bar-fill"
          style={{ width: `${Math.min(100, Math.max(0, score))}%`, background: color }}
        />
      </div>
      <span className="mono" style={{ fontSize: 12.5, fontWeight: 600, color }}>
        {score.toFixed(1)}
      </span>
    </div>
  );
}

/** Render simple bold (`**text**`) and inline code (`` `code` ``) safely without HTML injection. */
export function SafeFormattedText({ text }: { text: string }) {
  const lines = text.split("\n");
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      {lines.map((line, idx) => {
        if (!line.trim()) return <div key={idx} style={{ height: 4 }} />;
        return <div key={idx}>{renderInlineTokens(line)}</div>;
      })}
    </div>
  );
}

function renderInlineTokens(line: string): ReactNode[] {
  const parts = line.split(/(\*\*[^*]+\*\*|`[^`]+`)/g);
  return parts.map((part, i) => {
    if (part.startsWith("**") && part.endsWith("**")) {
      return (
        <strong key={i} style={{ color: "#f8fafc" }}>
          {part.slice(2, -2)}
        </strong>
      );
    }
    if (part.startsWith("`") && part.endsWith("`")) {
      return (
        <code
          key={i}
          className="mono"
          style={{
            background: "rgba(15, 23, 42, 0.9)",
            border: "1px solid #23314d",
            padding: "1px 5px",
            borderRadius: 5,
            fontSize: 12,
            color: "#7dd3fc",
          }}
        >
          {part.slice(1, -1)}
        </code>
      );
    }
    return <span key={i}>{part}</span>;
  });
}
