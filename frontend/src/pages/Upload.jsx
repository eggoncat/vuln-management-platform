import { useState } from "react";
import { Link } from "react-router-dom";
import { uploadCSV } from "../api";

export default function Upload() {
  const [file, setFile] = useState(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  async function submit(e) {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await uploadCSV(file));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <h1>Import scan</h1>
      <div className="panel">
        <p className="hint">
          Upload a scan CSV. Each row is validated (IP address, CVE format, CVE known,
          status, dates). Findings that already exist are skipped, so re-uploading the
          same file is safe.
        </p>
        <div className="filters">
          <input
            type="file"
            accept=".csv,text/csv"
            onChange={(e) => setFile(e.target.files[0] ?? null)}
          />
          <button onClick={submit} disabled={!file || busy}>
            {busy ? "Importing..." : "Import"}
          </button>
        </div>
      </div>

      {error && <p className="error">Import failed: {error}</p>}

      {result && (
        <>
          <section className="cards" style={{ marginTop: 16 }}>
            <div className="card" style={{ borderTopColor: "#16a34a" }}>
              <div className="card-value">{result.imported}</div>
              <div className="card-label">Imported</div>
            </div>
            <div className="card" style={{ borderTopColor: "#ca8a04" }}>
              <div className="card-value">{result.duplicates}</div>
              <div className="card-label">Duplicates skipped</div>
            </div>
            <div className="card" style={{ borderTopColor: "#dc2626" }}>
              <div className="card-value">{result.rejected.length}</div>
              <div className="card-label">Rejected</div>
            </div>
          </section>

          {result.rejected.length > 0 && (
            <div className="panel">
              <h2>Rejected rows</h2>
              <table>
                <thead>
                  <tr><th>CSV line</th><th>Reason</th></tr>
                </thead>
                <tbody>
                  {result.rejected.map((r) => (
                    <tr key={r.line}>
                      <td>{r.line}</td>
                      <td>{r.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <p><Link to="/assets">View assets</Link> | <Link to="/">View dashboard</Link></p>
        </>
      )}
    </>
  );
}