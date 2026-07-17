import { Routes, Route } from "react-router-dom";
import Home from "./pages/Home";
import Alerts from "./pages/Alerts";
import Changes from "./pages/Changes";
import Reference from "./pages/Reference";
import Twin from "./pages/Twin";
import ModelMetrics from "./pages/ModelMetrics";
import LoginGate from "./components/LoginGate";
import { useAuth } from "./context/AuthContext";

export default function App() {
  const { authRequired, authenticated, checking, error } = useAuth();

  if (checking) {
    return (
      <div className="flex min-h-screen items-center justify-center">
        <p className="text-sm text-slate-500">Chargement…</p>
      </div>
    );
  }

  if (error && !authenticated) {
    return (
      <div className="flex min-h-screen items-center justify-center px-4">
        <div className="glass-card max-w-md p-8 text-center">
          <p className="luxury-heading mb-2 text-lg text-severity-critique">Backend injoignable</p>
          <p className="text-sm text-slate-500">{error}</p>
        </div>
      </div>
    );
  }

  if (authRequired && !authenticated) {
    return <LoginGate />;
  }

  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/alertes" element={<Alerts />} />
      <Route path="/changements" element={<Changes />} />
      <Route path="/reference" element={<Reference />} />
      <Route path="/twin" element={<Twin />} />
      <Route path="/modele" element={<ModelMetrics />} />
    </Routes>
  );
}
