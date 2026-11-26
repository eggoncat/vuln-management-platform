import { NavLink, Route, Routes } from "react-router-dom";
import Dashboard from "./pages/Dashboard.jsx";
import Assets from "./pages/Assets.jsx";
import AssetDetail from "./pages/AssetDetail.jsx";
import CVEs from "./pages/CVEs.jsx";
import CVEDetail from "./pages/CVEDetail.jsx";
import Upload from "./pages/Upload.jsx";

export default function App() {
  return (
    <>
      <header className="topbar">
        <strong>Vulnerability Management Platform</strong>
        <nav>
          <NavLink to="/" end>Dashboard</NavLink>
          <NavLink to="/assets">Assets</NavLink>
          <NavLink to="/cves">CVEs</NavLink>
          <NavLink to="/import">Import</NavLink>
        </nav>
        <span className="demo-tag">Synthetic demo data</span>
      </header>
      <main className="page">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/assets" element={<Assets />} />
          <Route path="/assets/:id" element={<AssetDetail />} />
          <Route path="/cves" element={<CVEs />} />
          <Route path="/cves/:id" element={<CVEDetail />} />
          <Route path="/import" element={<Upload />} />
        </Routes>
      </main>
    </>
  );
}