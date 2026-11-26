import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getJSON } from "../api";

const SEVERITY_COLORS = {
  Critical: "#dc2626", High: "#ea580c", Medium: "#ca8a04", Low: "#16a34a",
};
const STATUS_COLORS = {
  Open: "#dc2626", "In Progress": "#ca8a04", Resolved: "#2563eb", Verified: "#16a34a",
};

export default function CVEDetail() {
  const { id } = useParams();
  const [cve, setCve] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    setCve(null);
    getJSON(`/cves/${id}`).then(setCve).catch((e) => setError(e.message));
  }, [id]);

  if (error) return <p className="error">Could not load this CVE: {error}</p>;
  if (!cve) return <p>Loading...</p>;

  const rs = cve.remediation_status;
  // Earliest due date among findings that are still open
  const openDueDates = cve.affected_assets
    .filter((a) => a.status === "Open" || a.status === "In Progress")
    .map((a) => a.due_date)
    .sort();
  const nextDue = openDueDates[0] ?? "none (nothing open)";

  return (
    <>
      <p><Link to="/cves">&larr; All CVEs</Link></p>
      <h1>
        {cve.cve_id}{" "}
        <span className="badge" style={{ background: SEVERITY_COLORS[cve.severity] }}>
          {cve.severity}
        </span>
      </h1>
      <p className="hint">
        CVSS {cve.cvss.toFixed(1)} | <a href={cve.nvd_url} target="_blank" rel="noreferrer">View on NVD</a>
      </p>
      <div className="panel">
        <p>{cve.description}</p>
      </div>

      <section className="cards">
        {Object.entries(rs.by_status).map(([name, value]) => (
          <div key={name} className="card" style={{ borderTopColor: STATUS_COLORS[name] }}>
            <div className="card-value">{value}</div>
            <div className="card-label">{name}</div>
          </div>
        ))}
        <div className="card" style={{ borderTopColor: "#7c3aed" }}>
          <div className="card-value">{rs.overdue}</div>
          <div className="card-label">Overdue</div>
        </div>
      </section>
      <p className="hint">
        {rs.total_findings} findings in total, {rs.open} still open.
        Earliest open due date: {nextDue}.
      </p>

      <div className="panel">
        <h2>Affected applications ({cve.affected_applications.length})</h2>
        <table>
          <thead>
            <tr><th>Application</th><th>Owner</th><th>Affected assets</th><th>Open findings</th></tr>
          </thead>
          <tbody>
            {cve.affected_applications.map((a) => (
              <tr key={a.application}>
                <td>{a.application}</td>
                <td>{a.owner}</td>
                <td>{a.affected_assets}</td>
                <td><strong>{a.open_findings}</strong></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="panel" style={{ marginTop: 16 }}>
        <h2>Affected assets ({cve.affected_assets.length})</h2>
        <table>
          <thead>
            <tr>
              <th>Host</th><th>Env</th><th>Application</th><th>Software</th>
              <th>Port</th><th>Risk</th><th>Status</th><th>Due</th>
            </tr>
          </thead>
          <tbody>
            {cve.affected_assets.map((a) => (
              <tr key={a.finding_id}>
                <td><Link to={`/assets/${a.asset_id}`}>{a.hostname}</Link></td>
                <td>{a.environment}</td>
                <td>{a.application}</td>
                <td>{a.software}</td>
                <td>{a.port === 0 ? "local" : a.port}</td>
                <td><strong>{a.risk_score}</strong></td>
                <td>{a.status}</td>
                <td>
                  {a.due_date}
                  {a.overdue && <span className="badge overdue">overdue</span>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}