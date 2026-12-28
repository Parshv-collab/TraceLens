import { useCallback, useEffect, useState } from "react";
import {
  apiClient,
  HealthResponse,
  initConnectionFromRuntime,
  MonitorStatus,
  ProjectRecord,
} from "./api/client";
import { ActivityCentreSection } from "./sections/ActivityCentreSection";
import { AnalysisSection } from "./sections/AnalysisSection";
import { ErrorBanner, formatApiError, SectionId, SectionSharedProps, StatusBadge } from "./sections/common";
import { DependenciesSection } from "./sections/DependenciesSection";
import { HistorySection } from "./sections/HistorySection";
import { ImpactSection } from "./sections/ImpactSection";
import { InvestigationsSection } from "./sections/InvestigationsSection";
import { MutationSection } from "./sections/MutationSection";
import { OverviewSection } from "./sections/OverviewSection";
import { ProjectsSection } from "./sections/ProjectsSection";
import { ReportsSection } from "./sections/ReportsSection";
import { RuntimeSection } from "./sections/RuntimeSection";
import { SettingsSection } from "./sections/SettingsSection";
import { TerminalSection } from "./sections/TerminalSection";

interface NavItem {
  id: SectionId;
  label: string;
  group: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", group: "Workspace" },
  { id: "projects", label: "Projects", group: "Workspace" },
  { id: "analysis", label: "Analysis", group: "Verification" },
  { id: "investigations", label: "Investigations", group: "Verification" },
  { id: "runtime", label: "Runtime", group: "Telemetry" },
  { id: "mutation", label: "Mutation", group: "Telemetry" },
  { id: "history", label: "History", group: "Intelligence" },
  { id: "dependencies", label: "Dependencies", group: "Intelligence" },
  { id: "impact", label: "Impact", group: "Intelligence" },
  { id: "reports", label: "Reports", group: "Outputs" },
  { id: "activities", label: "Activity Centre", group: "Operations" },
  { id: "settings", label: "Settings", group: "Operations" },
  { id: "terminal", label: "Integrated Terminal", group: "Operations" },
];

export interface AppProps {
  initialSection?: SectionId;
  skipInitialBootstrap?: boolean;
}

export function App({ initialSection = "overview", skipInitialBootstrap = false }: AppProps) {
  const [section, setSection] = useState<SectionId>(initialSection);
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [activeProject, setActiveProject] = useState<ProjectRecord | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [monitorStatus, setMonitorStatus] = useState<MonitorStatus | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [globalError, setGlobalError] = useState<string | null>(null);
  const [bootstrapped, setBootstrapped] = useState(skipInitialBootstrap);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  const refreshHealth = useCallback(async () => {
    const h = await apiClient.health();
    setHealth(h);
  }, []);

  const refreshProjects = useCallback(async () => {
    const res = await apiClient.listProjects();
    const list = res.projects || [];
    setProjects(list);
    setActiveProject((prev) => {
      if (prev) {
        const match = list.find((p) => p.project_id === prev.project_id);
        if (match) return match;
      }
      return list[0] ?? null;
    });
  }, []);

  const refreshMonitor = useCallback(async () => {
    const st = await apiClient.monitorStatus();
    setMonitorStatus(st);
  }, []);

  useEffect(() => {
    if (skipInitialBootstrap) return;
    let cancelled = false;
    (async () => {
      try {
        await initConnectionFromRuntime();
        if (cancelled) return;
        const [hlRes, prjRes, monRes] = await Promise.allSettled([
          apiClient.health(),
          apiClient.listProjects(),
          apiClient.monitorStatus(),
        ]);
        if (cancelled) return;
        if (hlRes.status === "fulfilled") {
          setHealth(hlRes.value);
        }
        if (prjRes.status === "fulfilled") {
          const list = prjRes.value.projects || [];
          setProjects(list);
          setActiveProject((prev) => prev ?? list[0] ?? null);
        }
        if (monRes.status === "fulfilled") {
          setMonitorStatus(monRes.value);
        }
      } catch (err) {
        if (!cancelled) {
          setGlobalError(formatApiError(err));
        }
      } finally {
        if (!cancelled) {
          setBootstrapped(true);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [skipInitialBootstrap]);

  const handleStartMonitor = useCallback(async (intervalS?: number) => {
    const st = await apiClient.monitorStart(intervalS);
    setMonitorStatus(st);
  }, []);

  const handleStopMonitor = useCallback(async () => {
    const st = await apiClient.monitorStop();
    setMonitorStatus(st);
  }, []);

  const handleHeaderToggleMonitor = async () => {
    setGlobalError(null);
    try {
      if (monitorStatus?.running) {
        await handleStopMonitor();
      } else {
        await handleStartMonitor();
      }
    } catch (err) {
      setGlobalError(formatApiError(err));
    }
  };

  const sharedProps: SectionSharedProps = {
    activeProject,
    projects,
    onProjectsChanged: refreshProjects,
    onSelectProject: setActiveProject,
    monitorStatus,
    onStartMonitor: handleStartMonitor,
    onStopMonitor: handleStopMonitor,
    onRefreshHealth: async () => {
      await refreshHealth();
      await refreshProjects();
      await refreshMonitor();
    },
    onNavigate: setSection,
    theme,
    onToggleTheme: () => setTheme((t) => (t === "dark" ? "light" : "dark")),
  };

  const renderSection = () => {
    switch (section) {
      case "overview":
        return <OverviewSection {...sharedProps} />;
      case "projects":
        return <ProjectsSection {...sharedProps} />;
      case "analysis":
        return <AnalysisSection {...sharedProps} />;
      case "investigations":
        return <InvestigationsSection {...sharedProps} />;
      case "runtime":
        return <RuntimeSection {...sharedProps} />;
      case "mutation":
        return <MutationSection {...sharedProps} />;
      case "history":
        return <HistorySection {...sharedProps} />;
      case "dependencies":
        return <DependenciesSection {...sharedProps} />;
      case "impact":
        return <ImpactSection {...sharedProps} />;
      case "reports":
        return <ReportsSection {...sharedProps} />;
      case "activities":
        return <ActivityCentreSection {...sharedProps} />;
      case "settings":
        return <SettingsSection {...sharedProps} />;
      case "terminal":
        return <TerminalSection {...sharedProps} />;
    }
  };

  return (
    <div className="tl-shell">
      <aside className="tl-sidebar" aria-label="Primary Navigation">
        <div className="tl-brand">
          <div className="tl-brand-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="10.5" cy="10.5" r="6.5" />
              <path d="M6.8 11.2 L9 8.6 L11.5 12.6 L14 9.6" />
              <line x1="15.4" y1="15.4" x2="20.5" y2="20.5" />
            </svg>
          </div>
          <div>
            <div className="tl-brand-name">TraceLens</div>
            <div className="tl-brand-sub">Behaviour Intelligence</div>
          </div>
        </div>

        <nav className="tl-nav">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`tl-nav-item ${section === item.id ? "is-active" : ""}`}
              aria-current={section === item.id ? "page" : undefined}
              onClick={() => setSection(item.id)}
            >
              <span>{item.label}</span>
              <span className="tl-nav-group">{item.group}</span>
            </button>
          ))}
        </nav>

        <div className="tl-sidebar-footer">
          <div className="tl-xs tl-muted">Execution Policy: AST-only default</div>
          <div className="tl-xs tl-muted">
            Auth: Loopback Bearer ({bootstrapped ? "ready" : "connecting"})
          </div>
        </div>
      </aside>

      <div className="tl-workspace">
        <header className="tl-topbar">
          <div className="tl-topbar-left">
            <label className="tl-project-picker">
              <span className="tl-xs tl-muted">Active Project</span>
              <select
                aria-label="Active Project"
                value={activeProject?.project_id || ""}
                onChange={(e) => {
                  const found = projects.find((p) => p.project_id === e.target.value) || null;
                  setActiveProject(found);
                }}
              >
                <option value="">-- No Active Project --</option>
                {projects.map((p) => (
                  <option key={p.project_id} value={p.project_id}>
                    {p.name} ({p.repo_path})
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="tl-topbar-right">
            <StatusBadge tone={health?.status === "ok" ? "ok" : "warn"}>
              {health ? `Healthy v${health.version}` : "Disconnected"}
            </StatusBadge>
            <button
              type="button"
              className={`tl-btn tl-btn-xs ${monitorStatus?.running ? "tl-btn-danger" : "tl-btn-secondary"}`}
              onClick={() => void handleHeaderToggleMonitor()}
              aria-label="Header Monitor Toggle"
            >
              {monitorStatus?.running ? "Monitor: Running (Stop)" : "Monitor: Stopped (Start)"}
            </button>
            <button
              type="button"
              className="tl-btn tl-btn-ghost tl-btn-xs"
              onClick={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
            >
              {theme === "dark" ? "Light Mode" : "Dark Mode"}
            </button>
          </div>
        </header>

        <main className="tl-main">
          <ErrorBanner error={globalError} onDismiss={() => setGlobalError(null)} />
          {renderSection()}
        </main>
      </div>
    </div>
  );
}

export default App;
