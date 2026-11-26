import { useEffect, useState } from "react";
import {
  Bar, BarChart, CartesianGrid, Cell, Legend, Pie, PieChart,
  ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import { getJSON } from "../api";
import { Link } from "react-router-dom";

const SEVERITY_COLORS = {
  Critical: "#dc2626", High: "#ea580c", Medium: "#ca8a04", Low: "#16a34a",
};
const STATUS_COLORS = {
  Open: "#dc2626", "In Progress": "#ca8a04", Resolved: "#2563eb", Verified: "#16a34a",
};

function toRows(obj) {
  return Object.entries(obj).map(([name, value]) => ({ name, value }));
}

export default function Dashboard() {
  const [data, setData] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    getJSON("/dashboard/summary").then(setData).catch((e) => setError(e.message));
  }, []);

  if (error) return <p className="error">Could not load the dashboard: {error}</p>;
  if (!data) return <p>Loading...</p>;

  const severity = toRows(data.open_by_severity);
  const status = toRows(data.by_status);
  const overdue = toRows(data.overdue.by_severity);

  return (
    <>
      <h1>Dashboard</h1>

      <section className="cards">
        {severity.map(({ name, value }) => (
          <div key={name} className="card" style={{ borderTopColor: SEVERITY_COLORS[name] }}>
            <div className="card-value">{value}</div>
            <div className="card-label">{name} (open)</div>
          </div>
        ))}
        <div className="card" style={{ borderTopColor: "#7c3aed" }}>
          <div className="card-value">{data.overdue.total}</div>
          <div className="card-label">Overdue</div>
        </div>
      </section>

      <section className="grid">
        <div className="panel">
          <h2>Open vulnerabilities by severity</h2>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={severity}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="name" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="value" name="Open findings">
                {severity.map((r) => <Cell key={r.name} fill={SEVERITY_COLORS[r.name]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="panel">
          <h2>Open vulnerabilities by application</h2>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={data.open_by_application} layout="vertical" margin={{ left: 40 }}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis type="number" allowDecimals={false} />
              <YAxis type="category" dataKey="application" width={120} />
              <Tooltip />
              <Bar dataKey="open" name="Open findings" fill="#2563eb" />
            </BarChart>
          </ResponsiveContainer>
        </div>

        <div className="panel">
          <h2>All findings by status</h2>
          <ResponsiveContainer width="100%" height={260}>
            <PieChart margin={{ top: 20, right: 20, bottom: 0, left: 20 }}>
              <Pie data={status} dataKey="value" nameKey="name" outerRadius={90} label>
                {status.map((r) => <Cell key={r.name} fill={STATUS_COLORS[r.name]} />)}
              </Pie>
              <Tooltip />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>

        <div className="panel">
          <h2>Overdue remediation by severity</h2>
          <ResponsiveContainer width="100%" height={260}>
            <BarChart data={overdue}>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="name" />
              <YAxis allowDecimals={false} />
              <Tooltip />
              <Bar dataKey="value" name="Overdue findings">
                {overdue.map((r) => <Cell key={r.name} fill={SEVERITY_COLORS[r.name]} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </section>

      <section className="panel">
        <h2>Top 10 risks</h2>
        <p className="hint">Risk score = CVSS x environment weight (PROD 1.5, UAT 1.0, DEV 0.5).</p>
        <table>
          <thead>
            <tr>
              <th>CVE</th><th>Host</th><th>Env</th><th>CVSS</th>
              <th>Risk</th><th>Status</th><th>Due</th>
            </tr>
          </thead>
          <tbody>
            {data.top_risks.map((r) => (
              <tr key={r.finding_id}>
                <td><Link to={`/cves/${r.cve_id}`}>{r.cve_id}</Link></td>
                <td>{r.hostname}</td>
                <td>{r.environment}</td>
                <td>{r.cvss}</td>
                <td><strong>{r.risk_score}</strong></td>
                <td>{r.status}</td>
                <td>{r.due_date}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </>
  );
}