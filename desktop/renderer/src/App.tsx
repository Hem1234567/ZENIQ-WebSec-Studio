import { Suspense, lazy, useEffect } from "react";
import { HashRouter, Navigate, Route, Routes, useNavigate } from "react-router-dom";
import { Layout } from "./components/Layout";
import { ErrorBox, Spinner } from "./components/ui";
import { useAppStore } from "./store/appStore";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const AutoAnalyzer = lazy(() => import("./pages/AutoAnalyzer"));
const Recon = lazy(() => import("./pages/Recon"));
const ContentInventory = lazy(() => import("./pages/ContentInventory"));
const HttpInspector = lazy(() => import("./pages/HttpInspector"));
const VulnLab = lazy(() => import("./pages/VulnLab"));
const BrowserInspector = lazy(() => import("./pages/BrowserInspector"));
const PayloadLab = lazy(() => import("./pages/PayloadLab"));
const CtfAssistant = lazy(() => import("./pages/CtfAssistant"));
const Forensics = lazy(() => import("./pages/Forensics"));
const NetworkAnalysis = lazy(() => import("./pages/NetworkAnalysis"));
const AiAssistant = lazy(() => import("./pages/AiAssistant"));
const Reports = lazy(() => import("./pages/Reports"));
const ToolManager = lazy(() => import("./pages/ToolManager"));
const ProjectManager = lazy(() => import("./pages/ProjectManager"));
const Settings = lazy(() => import("./pages/Settings"));
const About = lazy(() => import("./pages/About"));

function MenuBridge() {
  const navigate = useNavigate();
  useEffect(() => {
    if (!window.zeniq) return;
    return window.zeniq.onMenuAction((action) => {
      if (action === "new-project") navigate("/projects?new=1");
      if (action === "about") navigate("/about");
    });
  }, [navigate]);
  return null;
}

export default function App() {
  const ready = useAppStore((s) => s.ready);
  const bootError = useAppStore((s) => s.bootError);
  const init = useAppStore((s) => s.init);

  useEffect(() => {
    void init();
  }, [init]);

  if (!ready) {
    return (
      <div className="flex h-full items-center justify-center bg-bg0">
        <Spinner label="Starting ZENIQ WebSec Studio…" />
      </div>
    );
  }
  return (
    <HashRouter>
      <MenuBridge />
      <Routes>
        <Route element={<Layout />}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route
            path="*"
            element={
              <div className="p-6">
                {bootError ? (
                  <ErrorBox message={`Backend connection failed: ${bootError}. Start the backend or check the data folder.`} onRetry={() => window.location.reload()} />
                ) : null}
                <Suspense fallback={<Spinner />}>
                  <Routes>
                    <Route path="/dashboard" element={<Dashboard />} />
                    <Route path="/analyzer" element={<AutoAnalyzer />} />
                    <Route path="/recon" element={<Recon />} />
                    <Route path="/content" element={<ContentInventory />} />
                    <Route path="/http" element={<HttpInspector />} />
                    <Route path="/vuln-lab" element={<VulnLab />} />
                    <Route path="/browser" element={<BrowserInspector />} />
                    <Route path="/payloads" element={<PayloadLab />} />
                    <Route path="/ctf" element={<CtfAssistant />} />
                    <Route path="/forensics" element={<Forensics />} />
                    <Route path="/network" element={<NetworkAnalysis />} />
                    <Route path="/ai" element={<AiAssistant />} />
                    <Route path="/reports" element={<Reports />} />
                    <Route path="/tools" element={<ToolManager />} />
                    <Route path="/projects" element={<ProjectManager />} />
                    <Route path="/settings" element={<Settings />} />
                    <Route path="/about" element={<About />} />
                    <Route path="*" element={<Navigate to="/dashboard" replace />} />
                  </Routes>
                </Suspense>
              </div>
            }
          />
        </Route>
      </Routes>
    </HashRouter>
  );
}
