import { useEffect, useState } from "react";
import { Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import { api } from "../api";
import type { AuditLogEntry, AuditVerifyResult, User } from "../types";

interface AuditViewProps {
  user: User;
}

export function AuditView({ user }: AuditViewProps) {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [verify, setVerify] = useState<AuditVerifyResult | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const canViewAudit = user.role === "admin" || user.role === "analyst";

  async function loadAudit() {
    if (!canViewAudit) return;
    setLoading(true);
    setError(null);
    try {
      const [entries, verification] = await Promise.all([
        api.listAuditLogs(100),
        api.verifyAuditChain(),
      ]);
      setLogs(entries);
      setVerify(verification);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit trail");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAudit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user.role]);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Security Architecture Matrix */}
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            <Lock size={16} color="#38bdf8" /> Zero-Trust & AI Security Controls
          </h3>
          <span className="badge badge-info">Current Role: {user.role}</span>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 12, fontSize: 12.5 }}>
          <div style={{ background: "var(--bg-elevated)", padding: 12, borderRadius: 10, border: "1px solid var(--border)" }}>
            <strong>Authentication & Passwords</strong>
            <div style={{ color: "var(--text-secondary)", marginTop: 4 }}>
              Per-user salted scrypt hashing + HS256 JWT + constant-time signature checks + login rate limiting.
            </div>
          </div>
          <div style={{ background: "var(--bg-elevated)", padding: 12, borderRadius: 10, border: "1px solid var(--border)" }}>
            <strong>Least-Privilege RBAC</strong>
            <div style={{ color: "var(--text-secondary)", marginTop: 4 }}>
              Admin (full + user/delete), Analyst (triage, scan, quarantine), Viewer (read-only dashboards & scoped copilot).
            </div>
          </div>
          <div style={{ background: "var(--bg-elevated)", padding: 12, borderRadius: 10, border: "1px solid var(--border)" }}>
            <strong>AI Copilot Guardrails</strong>
            <div style={{ color: "var(--text-secondary)", marginTop: 4 }}>
              Prompt-injection & secret-exfiltration detection, parameterized ORM retrieval (zero raw SQL), and audit logging.
            </div>
          </div>
          <div style={{ background: "var(--bg-elevated)", padding: 12, borderRadius: 10, border: "1px solid var(--border)" }}>
            <strong>Tamper-Evident Audit Chain</strong>
            <div style={{ color: "var(--text-secondary)", marginTop: 4 }}>
              Every login, asset mutation, triage, and AI query is SHA-256 hash-chained to detect tampering.
            </div>
          </div>
        </div>
      </div>

      {!canViewAudit ? (
        <div className="alert-banner alert-error">
          <ShieldAlert size={16} />
          Role <strong>{user.role}</strong> is restricted from viewing raw security audit logs (Admin / Analyst required).
        </div>
      ) : (
        <>
          {verify && (
            <div className={`alert-banner ${verify.valid ? "alert-success" : "alert-error"}`} style={{ justifyContent: "space-between" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                {verify.valid ? <ShieldCheck size={18} /> : <ShieldAlert size={18} />}
                <span>
                  <strong>{verify.valid ? "SHA-256 Chain Verified" : "Chain Integrity Failure"}:</strong> {verify.message}
                </span>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => void loadAudit()} disabled={loading}>
                Re-verify Chain
              </button>
            </div>
          )}

          {error && <div className="alert-banner alert-error">{error}</div>}

          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Tamper-Evident Audit Log ({logs.length} recent events)</h3>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID / Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Resource</th>
                    <th>Details</th>
                    <th>SHA-256 Chain Hash</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((entry) => (
                    <tr key={entry.id}>
                      <td>
                        <div className="mono" style={{ fontWeight: 600 }}>#{entry.id}</div>
                        <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                          {new Date(entry.timestamp).toLocaleString()}
                        </div>
                      </td>
                      <td>
                        <div style={{ fontWeight: 500 }}>{entry.actor_username}</div>
                        <span className="badge badge-neutral">{entry.actor_role}</span>
                      </td>
                      <td>
                        <span
                          className={`badge ${
                            entry.action.includes("FAILED") || entry.action.includes("BLOCKED")
                              ? "badge-critical"
                              : "badge-info"
                          }`}
                        >
                          {entry.action}
                        </span>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {entry.resource_type}:{entry.resource_id}
                      </td>
                      <td className="mono" style={{ fontSize: 11.5, color: "var(--text-secondary)", maxWidth: 280 }}>
                        {JSON.stringify(entry.details)}
                      </td>
                      <td className="mono" style={{ fontSize: 11, color: "#7dd3fc" }}>
                        {entry.entry_hash.slice(0, 14)}...
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
