import { useEffect, useState } from "react";
import {
  Activity,
  Bot,
  FileLock2,
  LogOut,
  Server,
  Shield,
  ShieldAlert,
} from "lucide-react";
import { api, getStoredToken, setStoredToken } from "./api";
import { AssetsView } from "./components/AssetsView";
import { AuditView } from "./components/AuditView";
import { CopilotView } from "./components/CopilotView";
import { DashboardView } from "./components/DashboardView";
import { LoginView } from "./components/LoginView";
import { VulnerabilitiesView } from "./components/VulnerabilitiesView";
import type { DashboardSummary, User } from "./types";

type TabId = "dashboard" | "copilot" | "assets" | "vulnerabilities" | "audit";

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [bootstrapping, setBootstrapping] = useState(true);
  const [tab, setTab] = useState<TabId>("dashboard");
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loadingSummary, setLoadingSummary] = useState(false);
  const [copilotPrompt, setCopilotPrompt] = useState<string | null>(null);
  const [selectedAssetId, setSelectedAssetId] = useState<number | null>(null);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setBootstrapping(false);
      return;
    }
    void (async () => {
      try {
        const me = await api.me();
        setUser(me);
      } catch {
        setStoredToken(null);
      } finally {
        setBootstrapping(false);
      }
    })();
  }, []);

  async function refreshDashboard() {
    if (!user) return;
    setLoadingSummary(true);
    try {
      const data = await api.dashboardSummary();
      setSummary(data);
    } catch {
      // handled per-view
    } finally {
      setLoadingSummary(false);
    }
  }

  useEffect(() => {
    if (user) {
      void refreshDashboard();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [user]);

  function handleLogout() {
    setStoredToken(null);
    setUser(null);
    setSummary(null);
    setSelectedAssetId(null);
  }

  async function handleOpenAssetByTag(tag: string) {
    try {
      const list = await api.listAssets({ search: tag });
      const exact = list.find((a) => a.asset_tag.toLowerCase() === tag.toLowerCase()) || list[0];
      if (exact) {
        setSelectedAssetId(exact.id);
        setTab("assets");
      }
    } catch {
      setTab("assets");
    }
  }

  if (bootstrapping) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center", color: "var(--text-secondary)" }}>
        Initializing secure session...
      </div>
    );
  }

  if (!user) {
    return <LoginView onLoginSuccess={(u) => setUser(u)} />;
  }

  const navItems: { id: TabId; label: string; icon: typeof Activity }[] = [
    { id: "dashboard", label: "Posture Overview", icon: Activity },
    { id: "copilot", label: "AI Security Copilot", icon: Bot },
    { id: "assets", label: "Asset Inventory", icon: Server },
    { id: "vulnerabilities", label: "Vulnerability Triage", icon: ShieldAlert },
    { id: "audit", label: "Security & Audit", icon: FileLock2 },
  ];

  const pageTitle: Record<TabId, string> = {
    dashboard: "Executive Security Posture",
    copilot: "AI Security Copilot",
    assets: "IT Asset Inventory (CMDB)",
    vulnerabilities: "Vulnerability & AI Risk Triage",
    audit: "Zero-Trust Controls & Tamper-Evident Audit",
  };

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={19} />
          </div>
          <div>
            <div className="brand-title">AegisAsset AI</div>
            <div className="brand-sub">Secure IT-AI SecOps</div>
          </div>
        </div>

        <nav className="nav-list">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${tab === item.id ? "active" : ""}`}
                onClick={() => setTab(item.id)}
              >
                <Icon size={16} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-footer">
          <div className="user-card">
            <div className="user-name">{user.full_name}</div>
            <div className="user-meta">
              <span className="mono">{user.username}</span>
              <span className="badge badge-info">{user.role}</span>
            </div>
          </div>
          <button type="button" className="btn btn-sm" onClick={handleLogout}>
            <LogOut size={14} /> Sign Out
          </button>
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <div style={{ fontWeight: 600, fontSize: 15.5 }}>{pageTitle[tab]}</div>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            {summary && (
              <span className="badge badge-neutral">
                Posture {summary.posture_score}/100 • {summary.kev_open_findings} KEVs Open
              </span>
            )}
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => setTab("copilot")}
            >
              <Bot size={14} /> AI Copilot
            </button>
          </div>
        </header>

        <main className="page-content">
          {tab === "dashboard" && (
            <DashboardView
              summary={summary}
              loading={loadingSummary}
              onRefresh={() => void refreshDashboard()}
              onAskCopilot={(prompt) => {
                setCopilotPrompt(prompt);
                setTab("copilot");
              }}
              onOpenAsset={(id) => {
                setSelectedAssetId(id);
                setTab("assets");
              }}
              onOpenFindings={() => setTab("vulnerabilities")}
            />
          )}

          {tab === "copilot" && (
            <CopilotView
              user={user}
              initialPrompt={copilotPrompt}
              onClearInitialPrompt={() => setCopilotPrompt(null)}
              onSelectAssetTag={(tag) => void handleOpenAssetByTag(tag)}
            />
          )}

          {tab === "assets" && (
            <AssetsView
              user={user}
              selectedAssetId={selectedAssetId}
              onSelectAssetId={setSelectedAssetId}
              onDataChanged={() => void refreshDashboard()}
            />
          )}

          {tab === "vulnerabilities" && (
            <VulnerabilitiesView user={user} onDataChanged={() => void refreshDashboard()} />
          )}

          {tab === "audit" && <AuditView user={user} />}
        </main>
      </div>
    </div>
  );
}
