import { useEffect, useState, type FormEvent } from "react";
import { Plus, Radar, Search, ShieldAlert, Trash2, X } from "lucide-react";
import { api } from "../api";
import type { Asset, AssetDetail, SoftwareItem, User } from "../types";
import { ExposureBadge, RiskBar, SeverityBadge, StatusBadge } from "./Badges";

interface AssetsViewProps {
  user: User;
  selectedAssetId: number | null;
  onSelectAssetId: (id: number | null) => void;
  onDataChanged: () => void;
}

export function AssetsView({
  user,
  selectedAssetId,
  onSelectAssetId,
  onDataChanged,
}: AssetsViewProps) {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [detail, setDetail] = useState<AssetDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [banner, setBanner] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [envFilter, setEnvFilter] = useState("");
  const [exposureFilter, setExposureFilter] = useState("");
  const [statusFilter, setStatusFilter] = useState("");

  const [showAddModal, setShowAddModal] = useState(false);
  const [newTag, setNewTag] = useState("AST-APP-013");
  const [newHost, setNewHost] = useState("payments-worker-01");
  const [newIp, setNewIp] = useState("10.25.8.30");
  const [newType, setNewType] = useState("container");
  const [newEnv, setNewEnv] = useState("production");
  const [newCrit, setNewCrit] = useState("critical");
  const [newOs, setNewOs] = useState("Ubuntu");
  const [newOsVer, setNewOsVer] = useState("22.04 LTS");
  const [newTeam, setNewTeam] = useState("Platform");
  const [newBu, setNewBu] = useState("FinTech Core");
  const [newExposure, setNewExposure] = useState("internet_facing");
  const [newPkgName, setNewPkgName] = useState("openssh-server");
  const [newPkgVer, setNewPkgVer] = useState("8.9p1");

  const canMutate = user.role === "admin" || user.role === "analyst";

  async function loadAssets() {
    setLoading(true);
    setError(null);
    try {
      const list = await api.listAssets({
        search,
        environment: envFilter,
        exposure: exposureFilter,
        status: statusFilter,
      });
      setAssets(list);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assets");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAssets();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [envFilter, exposureFilter, statusFilter]);

  useEffect(() => {
    if (!selectedAssetId) {
      setDetail(null);
      return;
    }
    void (async () => {
      try {
        const d = await api.getAsset(selectedAssetId);
        setDetail(d);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load asset detail");
      }
    })();
  }, [selectedAssetId]);

  async function handleFleetScan() {
    setError(null);
    try {
      const res = await api.scanAll();
      setBanner(`Fleet scan completed: ${res.assets_scanned} assets scanned, ${res.new_findings_detected} new findings detected.`);
      await loadAssets();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Fleet scan failed");
    }
  }

  async function handleCreateAsset(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const stack: SoftwareItem[] = newPkgName.trim()
        ? [{ name: newPkgName.trim(), version: newPkgVer.trim() || "1.0.0" }]
        : [];
      const created = await api.createAsset({
        asset_tag: newTag.trim(),
        hostname: newHost.trim(),
        ip_address: newIp.trim(),
        asset_type: newType,
        environment: newEnv,
        criticality: newCrit,
        os_name: newOs.trim(),
        os_version: newOsVer.trim(),
        owner_team: newTeam.trim(),
        business_unit: newBu.trim(),
        exposure: newExposure,
        software_stack: stack,
        tags: [newEnv, newExposure],
      });
      setShowAddModal(false);
      setBanner(`Registered ${created.asset_tag} (${created.open_findings_count} findings auto-detected).`);
      await loadAssets();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create asset");
    }
  }

  async function handleToggleQuarantine(id: number) {
    try {
      const updated = await api.toggleQuarantine(id);
      setBanner(`${updated.asset_tag} status changed to ${updated.status}.`);
      const d = await api.getAsset(id);
      setDetail(d);
      await loadAssets();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update quarantine");
    }
  }

  async function handleScanSingle(id: number) {
    try {
      const d = await api.scanAsset(id);
      setDetail(d);
      setBanner(`Scanned ${d.asset_tag}; composite risk score ${d.risk_score}/100.`);
      await loadAssets();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Asset scan failed");
    }
  }

  async function handleDeleteAsset(id: number) {
    try {
      await api.deleteAsset(id);
      onSelectAssetId(null);
      setBanner("Asset deleted from CMDB.");
      await loadAssets();
      onDataChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {banner && <div className="alert-banner alert-success">{banner}</div>}
      {error && <div className="alert-banner alert-error">{error}</div>}

      <div className="card">
        <div className="toolbar">
          <div style={{ position: "relative", flex: 1, minWidth: 220 }}>
            <Search size={14} style={{ position: "absolute", left: 10, top: 11, color: "var(--text-muted)" }} />
            <input
              className="input"
              style={{ width: "100%", paddingLeft: 32 }}
              placeholder="Search tag, hostname, IP, team, tag..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void loadAssets();
              }}
            />
          </div>

          <select className="select" value={envFilter} onChange={(e) => setEnvFilter(e.target.value)}>
            <option value="">All Environments</option>
            <option value="production">Production</option>
            <option value="staging">Staging</option>
            <option value="development">Development</option>
          </select>

          <select className="select" value={exposureFilter} onChange={(e) => setExposureFilter(e.target.value)}>
            <option value="">All Exposures</option>
            <option value="internet_facing">Internet-Facing</option>
            <option value="internal">Internal</option>
            <option value="isolated">Isolated</option>
          </select>

          <select className="select" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
            <option value="">All Statuses</option>
            <option value="active">Active</option>
            <option value="quarantined">Quarantined</option>
            <option value="decommissioned">Decommissioned</option>
          </select>

          <button type="button" className="btn" onClick={() => void loadAssets()} disabled={loading}>
            Search
          </button>

          {canMutate && (
            <>
              <button type="button" className="btn" onClick={() => void handleFleetScan()}>
                <Radar size={14} /> Fleet Scan
              </button>
              <button type="button" className="btn btn-primary" onClick={() => setShowAddModal(true)}>
                <Plus size={14} /> Register Asset
              </button>
            </>
          )}
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Asset Tag / Host</th>
                <th>Type & OS</th>
                <th>Env / Crit</th>
                <th>Exposure</th>
                <th>Status</th>
                <th>Open CVEs</th>
                <th>Risk Score</th>
              </tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr key={a.id} className="clickable-row" onClick={() => onSelectAssetId(a.id)}>
                  <td>
                    <div className="mono" style={{ fontWeight: 600, color: "#7dd3fc" }}>
                      {a.asset_tag}
                    </div>
                    <div style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                      {a.hostname} • <span className="mono">{a.ip_address}</span>
                    </div>
                  </td>
                  <td>
                    <div style={{ textTransform: "capitalize" }}>{a.asset_type.replace("_", " ")}</div>
                    <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                      {a.os_name} {a.os_version}
                    </div>
                  </td>
                  <td>
                    <div style={{ textTransform: "capitalize" }}>{a.environment}</div>
                    <div style={{ fontSize: 11.5, color: "var(--text-muted)", textTransform: "capitalize" }}>
                      {a.criticality} • {a.owner_team}
                    </div>
                  </td>
                  <td>
                    <ExposureBadge exposure={a.exposure} />
                  </td>
                  <td>
                    <StatusBadge status={a.status} />
                  </td>
                  <td className="mono">
                    {a.open_findings_count}{" "}
                    {a.kev_findings_count > 0 && (
                      <span className="badge badge-critical" style={{ marginLeft: 4 }}>
                        {a.kev_findings_count} KEV
                      </span>
                    )}
                  </td>
                  <td>
                    <RiskBar score={a.risk_score} />
                  </td>
                </tr>
              ))}
              {assets.length === 0 && (
                <tr>
                  <td colSpan={7} style={{ textAlign: "center", color: "var(--text-muted)", padding: 28 }}>
                    No assets match current filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Asset Detail Drawer */}
      {detail && (
        <div className="drawer-overlay" onClick={() => onSelectAssetId(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
              <div>
                <div className="mono" style={{ fontSize: 18, fontWeight: 700, color: "#7dd3fc" }}>
                  {detail.asset_tag}
                </div>
                <div style={{ fontSize: 13, color: "var(--text-secondary)" }}>
                  {detail.hostname} ({detail.ip_address})
                </div>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => onSelectAssetId(null)}>
                <X size={15} />
              </button>
            </div>

            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 16 }}>
              <ExposureBadge exposure={detail.exposure} />
              <StatusBadge status={detail.status} />
              <span className="badge badge-neutral">{detail.environment}</span>
              <span className="badge badge-info">Owner: {detail.owner_team}</span>
            </div>

            {canMutate && (
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 18 }}>
                <button type="button" className="btn btn-sm btn-primary" onClick={() => void handleScanSingle(detail.id)}>
                  <Radar size={14} /> Run Vulnerability Scan
                </button>
                <button type="button" className="btn btn-sm" onClick={() => void handleToggleQuarantine(detail.id)}>
                  <ShieldAlert size={14} />{" "}
                  {detail.status === "quarantined" ? "Release Quarantine" : "Quarantine Asset"}
                </button>
                {user.role === "admin" && (
                  <button type="button" className="btn btn-sm btn-danger" onClick={() => void handleDeleteAsset(detail.id)}>
                    <Trash2 size={14} /> Delete
                  </button>
                )}
              </div>
            )}

            <div className="card" style={{ marginBottom: 16, background: "var(--bg-root)" }}>
              <div style={{ fontSize: 12.5, fontWeight: 600, marginBottom: 8 }}>Installed Software Stack (SBOM)</div>
              <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                {detail.software_stack.map((pkg, idx) => (
                  <span key={idx} className="badge badge-neutral mono">
                    {pkg.name}@{pkg.version}
                  </span>
                ))}
              </div>
            </div>

            <div style={{ fontSize: 13.5, fontWeight: 600, marginBottom: 10 }}>
              Tracked Vulnerability Findings ({detail.findings.length})
            </div>
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {detail.findings.map((f) => (
                <div key={f.id} className="card" style={{ padding: 12, background: "var(--bg-elevated)" }}>
                  <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                    <span className="mono" style={{ fontWeight: 600 }}>
                      {f.cve_id}
                    </span>
                    <div style={{ display: "flex", gap: 6 }}>
                      {f.is_kev && <span className="badge badge-critical">KEV</span>}
                      <SeverityBadge severity={f.severity} />
                      <StatusBadge status={f.status} />
                    </div>
                  </div>
                  <div style={{ fontSize: 12.5, marginTop: 4 }}>{f.cve_title}</div>
                  <div style={{ fontSize: 11.5, color: "var(--text-secondary)", marginTop: 6 }}>
                    AI Priority: <strong>{f.ai_priority_score}</strong> — {f.ai_priority_reason}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Register Asset Modal */}
      {showAddModal && (
        <div className="overlay" onClick={() => setShowAddModal(false)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 14 }}>
              <h3 style={{ margin: 0 }}>Register IT Asset & Auto-Scan</h3>
              <button type="button" className="btn btn-sm" onClick={() => setShowAddModal(false)}>
                <X size={15} />
              </button>
            </div>
            <form onSubmit={handleCreateAsset} style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12 }}>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Asset Tag</label>
                <input className="input" style={{ width: "100%" }} value={newTag} onChange={(e) => setNewTag(e.target.value)} required />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Hostname</label>
                <input className="input" style={{ width: "100%" }} value={newHost} onChange={(e) => setNewHost(e.target.value)} required />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>IP Address</label>
                <input className="input" style={{ width: "100%" }} value={newIp} onChange={(e) => setNewIp(e.target.value)} required />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Asset Type</label>
                <select className="select" style={{ width: "100%" }} value={newType} onChange={(e) => setNewType(e.target.value)}>
                  <option value="server">Server</option>
                  <option value="container">Container</option>
                  <option value="cloud_vm">Cloud VM</option>
                  <option value="workstation">Workstation</option>
                  <option value="network_device">Network Device</option>
                  <option value="saas">SaaS</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Environment</label>
                <select className="select" style={{ width: "100%" }} value={newEnv} onChange={(e) => setNewEnv(e.target.value)}>
                  <option value="production">Production</option>
                  <option value="staging">Staging</option>
                  <option value="development">Development</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Criticality</label>
                <select className="select" style={{ width: "100%" }} value={newCrit} onChange={(e) => setNewCrit(e.target.value)}>
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Exposure</label>
                <select className="select" style={{ width: "100%" }} value={newExposure} onChange={(e) => setNewExposure(e.target.value)}>
                  <option value="internet_facing">Internet-Facing</option>
                  <option value="internal">Internal</option>
                  <option value="isolated">Isolated</option>
                </select>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Owner Team</label>
                <input className="input" style={{ width: "100%" }} value={newTeam} onChange={(e) => setNewTeam(e.target.value)} required />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>OS Name / Version</label>
                <div style={{ display: "flex", gap: 6 }}>
                  <input className="input" style={{ flex: 1 }} value={newOs} onChange={(e) => setNewOs(e.target.value)} required />
                  <input className="input" style={{ flex: 1 }} value={newOsVer} onChange={(e) => setNewOsVer(e.target.value)} required />
                </div>
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Business Unit</label>
                <input className="input" style={{ width: "100%" }} value={newBu} onChange={(e) => setNewBu(e.target.value)} required />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Software Package (SBOM)</label>
                <input className="input" style={{ width: "100%" }} value={newPkgName} onChange={(e) => setNewPkgName(e.target.value)} />
              </div>
              <div>
                <label style={{ fontSize: 12, color: "var(--text-secondary)" }}>Installed Version</label>
                <input className="input" style={{ width: "100%" }} value={newPkgVer} onChange={(e) => setNewPkgVer(e.target.value)} />
              </div>
              <div style={{ gridColumn: "1 / -1", display: "flex", justifyContent: "flex-end", gap: 10, marginTop: 8 }}>
                <button type="button" className="btn" onClick={() => setShowAddModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="btn btn-primary">
                  Create & Auto-Scan
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
