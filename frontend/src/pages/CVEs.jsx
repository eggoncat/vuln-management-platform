import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getJSON } from "../api";

const SEVERITY_COLORS = {
  Critical: "#dc2626", High: "#ea580c", Medium: "#ca8a04", Low: "#16a34a",
};

export default function CVEs() {
  const [cves, setCves] = useState(null);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("ALL");

  useEffect(() => {
    getJSON("/cves").then(setCves).catch((e) => setError(e.message));
  }, []);

  if (error) return <p className="error">Could not load CVEs: {error}</p>;
  if (!cves) return <p>Loading...</p>;

  const shown = cves.filter(
    (c) =>
      c.cve_id.toLowerCase().includes(search.toLowerCase()) &&
      (severity === "ALL" || c.severity === severity)
  );

  return (
    <>
      <h1>CVEs</h1>
      <div className="filters">
        <input
          placeholder="Search CVE ID..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
          {["ALL", "Critical", "High", "Medium", "Low"].map((v) => (
            <option key={v}>{v}</option>
          ))}
        </select>
        <span className="hint">{shown.length} of {cves.length} CVEs</span>
      </div>

      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>CVE</th><th>Severity</th><th>CVSS</th>
              <th>Affected assets</th><th>Open findings</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((c) => (
              <tr key={c.cve_id}>
                <td><Link to={`/cves/${c.cve_id}`}>{c.cve_id}</Link></td>
                <td>
                  <span className="badge" style={{ background: SEVERITY_COLORS[c.severity] }}>
                    {c.severity}
                  </span>
                </td>
                <td>{c.cvss.toFixed(1)}</td>
                <td>{c.affected_assets}</td>
                <td><strong>{c.open_findings}</strong></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}