import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";

function App() {
  const [health, setHealth] = useState("checking");
  const [assets, setAssets] = useState([]);

  useEffect(() => {
    fetch("/api/health")
      .then((response) => response.json())
      .then((data) => setHealth(data.status))
      .catch(() => setHealth("unavailable"));

    fetch("/api/assets")
      .then((response) => response.ok ? response.json() : [])
      .then(setAssets)
      .catch(() => setAssets([]));
  }, []);

  return (
    <main>
      <h1>Vulnerability Management Platform</h1>
      <p>Backend status: <strong>{health}</strong></p>
      <h2>Assets</h2>
      {assets.length === 0 ? <p>No assets have been added.</p> : (
        <ul>{assets.map((asset) => <li key={asset.id}>{asset.name} ({asset.hostname})</li>)}</ul>
      )}
    </main>
  );
}

createRoot(document.getElementById("root")).render(<App />);
