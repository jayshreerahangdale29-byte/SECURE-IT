import { useState, type FormEvent } from "react";
import { Lock, Shield, ShieldCheck, UserCheck } from "lucide-react";
import { api, setStoredToken } from "../api";
import type { User } from "../types";

interface LoginViewProps {
  onLoginSuccess: (user: User) => void;
}

const DEMO_ACCOUNTS = [
  {
    label: "Admin (CISO)",
    username: "admin",
    password: "Admin@123!",
    desc: "Full asset CMDB, fleet scans, finding triage, user & audit access",
    badge: "badge-purple",
  },
  {
    label: "Security Analyst",
    username: "analyst",
    password: "Analyst@123!",
    desc: "Asset onboarding, quarantine, triage playbooks & AI Copilot",
    badge: "badge-info",
  },
  {
    label: "Compliance Viewer",
    username: "viewer",
    password: "Viewer@123!",
    desc: "Read-only posture dashboards, findings & scoped AI Copilot",
    badge: "badge-neutral",
  },
];

export function LoginView({ onLoginSuccess }: LoginViewProps) {
  const [username, setUsername] = useState("analyst");
  const [password, setPassword] = useState("Analyst@123!");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function doLogin(u: string, p: string) {
    setLoading(true);
    setError(null);
    try {
      const res = await api.login(u, p);
      setStoredToken(res.access_token);
      onLoginSuccess(res.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void doLogin(username, password);
  }

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: 24,
        background:
          "radial-gradient(circle at 20% 20%, rgba(14, 165, 233, 0.14), transparent 45%), radial-gradient(circle at 80% 80%, rgba(99, 102, 241, 0.14), transparent 45%), #070b14",
      }}
    >
      <div
        style={{
          width: "min(920px, 100%)",
          display: "grid",
          gridTemplateColumns: "repeat(auto-fit, minmax(320px, 1fr))",
          gap: 20,
          alignItems: "stretch",
        }}
      >
        {/* Left Auth Form */}
        <div className="card" style={{ padding: 28, display: "flex", flexDirection: "column", justifyContent: "space-between" }}>
          <div>
            <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 20 }}>
              <div className="brand-icon" style={{ width: 42, height: 42 }}>
                <Shield size={22} />
              </div>
              <div>
                <div style={{ fontSize: 19, fontWeight: 700, letterSpacing: "-0.02em" }}>AegisAsset AI</div>
                <div style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>
                  Secure IT-AI Asset & Vulnerability Management
                </div>
              </div>
            </div>

            <form onSubmit={handleSubmit} style={{ display: "flex", flexDirection: "column", gap: 14 }}>
              <div>
                <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 6 }}>
                  Username
                </label>
                <input
                  className="input"
                  style={{ width: "100%" }}
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </div>

              <div>
                <label style={{ display: "block", fontSize: 12, color: "var(--text-secondary)", marginBottom: 6 }}>
                  Password
                </label>
                <input
                  className="input"
                  style={{ width: "100%" }}
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>

              {error && <div className="alert-banner alert-error">{error}</div>}

              <button type="submit" className="btn btn-primary" disabled={loading} style={{ marginTop: 4, padding: "10px 16px" }}>
                <Lock size={15} />
                {loading ? "Authenticating..." : "Sign In Securely"}
              </button>
            </form>
          </div>

          <div
            style={{
              marginTop: 22,
              paddingTop: 14,
              borderTop: "1px solid var(--border)",
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: 11.5,
              color: "var(--text-muted)",
            }}
          >
            <ShieldCheck size={15} color="#10b981" />
            Protected by scrypt hashing, HS256 JWT, RBAC & SHA-256 audit chain
          </div>
        </div>

        {/* Right Demo RBAC Quick-Sign-In */}
        <div className="card" style={{ padding: 28 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
            <UserCheck size={17} color="#38bdf8" />
            <h2 style={{ margin: 0, fontSize: 15.5 }}>Demo RBAC Personas</h2>
          </div>
          <p style={{ margin: "0 0 16px", fontSize: 12.5, color: "var(--text-secondary)", lineHeight: 1.5 }}>
            Select any seeded role to evaluate least-privilege RBAC enforcement and the AI Security Copilot immediately.
          </p>

          <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
            {DEMO_ACCOUNTS.map((acc) => (
              <button
                key={acc.username}
                type="button"
                disabled={loading}
                onClick={() => {
                  setUsername(acc.username);
                  setPassword(acc.password);
                  void doLogin(acc.username, acc.password);
                }}
                style={{
                  textAlign: "left",
                  background: "var(--bg-elevated)",
                  border: "1px solid var(--border-strong)",
                  borderRadius: 10,
                  padding: "12px 14px",
                  cursor: "pointer",
                  transition: "border-color 0.15s",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 4 }}>
                  <span style={{ fontWeight: 600, fontSize: 13.5 }}>{acc.label}</span>
                  <span className={`badge ${acc.badge}`}>{acc.username}</span>
                </div>
                <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>{acc.desc}</div>
              </button>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
