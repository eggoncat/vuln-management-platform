import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { getJSON } from "../api";

export default function Assets() {
  const [assets, setAssets] = useState(null);
  const [error, setError] = useState(null);
  const [search, setSearch] = useState("");
  const [env, setEnv] = useState("ALL");

  useEffect(() => {
    getJSON("/assets").then(setAssets).catch((e) => setError(e.message));
  }, []);

  if (error) return <p className="error">Could not load assets: {error}</p>;
  if (!assets) return <p>Loading...</p>;

  const shown = assets.filter(
    (a) =>
      a.hostname.toLowerCase().includes(search.toLowerCase()) &&
      (env === "ALL" || a.environment === env)
  );

  return (
    <>
      <h1>Assets</h1>
      <div className="filters">
        <input
          placeholder="Search hostname..."
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <select value={env} onChange={(e) => setEnv(e.target.value)}>
          {["ALL", "PROD", "UAT", "DEV"].map((v) => (
            <option key={v}>{v}</option>
          ))}
        </select>
        <span className="hint">{shown.length} of {assets.length} hosts</span>
      </div>

      <div className="panel">
        <table>
          <thead>
            <tr>
              <th>Host</th><th>Application</th><th>Environment</th>
              <th>OS</th><th>IP</th><th>Open vulns</th>
            </tr>
          </thead>
          <tbody>
            {shown.map((a) => (
              <tr key={a.id}>
                <td><Link to={`/assets/${a.id}`}>{a.hostname}</Link></td>
                <td>{a.application}</td>
                <td>{a.environment}</td>
                <td>{a.os}</td>
                <td>{a.ip}</td>
                <td><strong>{a.open_vulns}</strong></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}