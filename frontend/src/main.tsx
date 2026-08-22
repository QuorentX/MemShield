import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ToastProvider } from "./context/ToastContext";
import { AppShell } from "./components/AppShell";
import { OverviewPage } from "./pages/OverviewPage";
import { RiskPage } from "./pages/RiskPage";
import { ProcessesPage } from "./pages/ProcessesPage";
import { ProcessDetailPage } from "./pages/ProcessDetailPage";
import { DetectionsPage } from "./pages/DetectionsPage";
import { MemoryPage } from "./pages/MemoryPage";
import { TimelinePage } from "./pages/TimelinePage";
import { EvidencePage } from "./pages/EvidencePage";
import { ReportsPage } from "./pages/ReportsPage";
import "./index.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ToastProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<AppShell />}>
            <Route index element={<OverviewPage />} />
            <Route path="risk" element={<RiskPage />} />
            <Route path="processes" element={<ProcessesPage />} />
            <Route path="processes/:pid" element={<ProcessDetailPage />} />
            <Route path="detections" element={<DetectionsPage />} />
            <Route path="memory" element={<MemoryPage />} />
            <Route path="timeline" element={<TimelinePage />} />
            <Route path="evidence" element={<EvidencePage />} />
            <Route path="reports" element={<ReportsPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </ToastProvider>
  </StrictMode>,
);
