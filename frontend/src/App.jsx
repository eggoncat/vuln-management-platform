import { NavLink, Route, Routes } from "react-router-dom";
import Dashboard from "./pages/Dashboard.jsx";

export default function App() {
  return (
    <>
      <header className="topbar">
        <strong>Vulnerability Management Platform</strong>
        <nav>
          <NavLink to="/">Dashboard</NavLink>
        </nav>
        <span className="demo-tag">Synthetic demo data</span>
      </header>
      <main className="page">
        <Routes>
          <Route path="/" element={<Dashboard />} />
        </Routes>
      </main>
    </>
  );
}