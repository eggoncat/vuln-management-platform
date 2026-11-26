import { useCallback, useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { getJSON, patchJSON } from "../api";

const SEVERITY_COLORS = {
  Critical: "#dc2626", High: "#ea580c", Medium: "#ca8a04", Low: "#16a34a",
};

export default function AssetDetail() {
  const { id } = useParams();
  const [asset, setAsset] = useState(null);
  const [error, setError] = useState(null);
  const [actionError, setActionError] = useState(null);

  const load = useCallback(() => {
    getJSON(`/assets/${id}`).then(setAsset).catch((e) => setError(e.message));
  }, [id]);

  useEffect(load, [load]);

  async function changeStatus(findingId, status) {
    setActionError(null);
    try {
      await patchJSON(`/findings/${findingId}`, { status });
      load(); // reload so counts, overdue flags and buttons all refresh
    } catch (e) {
      setActionError(e.message);
    }
  }

  if (error) return <p className="error">Could not load this asset: {error}</p>;
  if (!asset) return <p>Loading...</p>;

  return (
    <>
      <p><Link to="/assets">&larr; All assets</Link></p>
      <h1>{asset.hostname}</h1>
      <p className="hint">
        {asset.ip} | {asset.os} | {asset.environment} | {asset.application}
        {asset.owner ? ` (owner: ${asset.owner})` : ""}
      </p>
      {actionError && <p className="error">{actionError}</p>}

      <div className="panel">
        <h2>Findings ({asset.findings.length})</h2>
        <table>
          <thead>
            <tr>
              <th>CVE</th><th>Severity</th><th>CVSS</th><th>Risk</th>
              <th>Software</th><th>Port</th><th>Status</th><th>Due</th><th>Move to</th>
            </tr>
          </thead>
          <tbody>
            {asset.findings.map((f) => (
              <tr key={f.id}>
                <td><Link to={`/cves/${f.cve_id}`}>{f.cve_id}</Link></td>
                <td>
                  <span className="badge" style={{ background: SEVERITY_COLORS[f.severity] }}>
                    {f.severity}
                  </span>
                </td>
                <td>{f.cvss.toFixed(1)}</td>
                <td><strong>{f.risk_score}</strong></td>
                <td>{f.software}</td>
                <td>{f.port === 0 ? "local" : f.port}</td>
                <td>{f.status}</td>
                <td>
                  {f.due_date}
                  {f.overdue && <span className="badge overdue">overdue</span>}
                </td>
                <td>
                  {f.allowed_next_statuses.length === 0 && <span className="hint">final</span>}
                  {f.allowed_next_statuses.map((s) => (
                    <button key={s} onClick={() => changeStatus(f.id, s)}>{s}</button>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}