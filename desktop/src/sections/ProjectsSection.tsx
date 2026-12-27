import { FormEvent, useState } from "react";
import { apiClient, ProjectRecord } from "../api/client";
import { ErrorBanner, formatApiError, SectionSharedProps, StatusBadge } from "./common";

export function ProjectsSection({
  activeProject,
  projects,
  onProjectsChanged,
  onSelectProject,
}: SectionSharedProps) {
  const [name, setName] = useState("");
  const [repoPath, setRepoPath] = useState("");
  const [srcDir, setSrcDir] = useState(".");
  const [testsDir, setTestsDir] = useState("tests");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const created = await apiClient.registerProject({
        name: name.trim() || undefined,
        repo_path: repoPath.trim(),
        src_dir: srcDir.trim() || ".",
        tests_dir: testsDir.trim() || "tests",
      });
      setNotice(`Registered project ${created.name} (${created.project_id})`);
      setName("");
      setRepoPath("");
      await onProjectsChanged();
      onSelectProject(created);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (proj: ProjectRecord) => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiClient.deleteProject(proj.project_id);
      if (activeProject?.project_id === proj.project_id) {
        onSelectProject(null);
      }
      setNotice(`Deleted project ${proj.name}`);
      await onProjectsChanged();
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="tl-section" aria-label="Projects">
      <div className="tl-section-header">
        <div>
          <h2>Projects Registry</h2>
          <p className="tl-muted">
            Register local Python/Git repositories and switch the active workstation context.
          </p>
        </div>
        <button
          type="button"
          className="tl-btn tl-btn-secondary"
          onClick={() => void onProjectsChanged()}
          disabled={busy}
        >
          Refresh Projects
        </button>
      </div>

      <ErrorBanner error={error} onDismiss={() => setError(null)} />
      {notice && <div className="tl-alert tl-alert-ok">{notice}</div>}

      <div className="tl-card">
        <h3>Register Repository</h3>
        <form className="tl-form-grid" onSubmit={(e) => void handleRegister(e)}>
          <label className="tl-field">
            <span>Project Name</span>
            <input
              type="text"
              placeholder="e.g. OrderFlow"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </label>
          <label className="tl-field">
            <span>Repository Path</span>
            <input
              type="text"
              required
              placeholder="/path/to/repo"
              value={repoPath}
              onChange={(e) => setRepoPath(e.target.value)}
            />
          </label>
          <label className="tl-field">
            <span>Source Directory</span>
            <input
              type="text"
              value={srcDir}
              onChange={(e) => setSrcDir(e.target.value)}
            />
          </label>
          <label className="tl-field">
            <span>Tests Directory</span>
            <input
              type="text"
              value={testsDir}
              onChange={(e) => setTestsDir(e.target.value)}
            />
          </label>
          <div className="tl-form-actions">
            <button type="submit" className="tl-btn tl-btn-primary" disabled={busy}>
              {busy ? "Registering..." : "Register Project"}
            </button>
          </div>
        </form>
      </div>

      <div className="tl-card">
        <h3>Registered Repositories ({projects.length})</h3>
        {projects.length === 0 ? (
          <p className="tl-muted">No projects registered yet. Add a local repository above.</p>
        ) : (
          <table className="tl-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Repo Path</th>
                <th>Src / Tests</th>
                <th>Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {projects.map((p) => {
                const isActive = activeProject?.project_id === p.project_id;
                return (
                  <tr key={p.project_id}>
                    <td>
                      <strong>{p.name}</strong>
                      <div className="tl-mono tl-xs tl-muted">{p.project_id}</div>
                    </td>
                    <td className="tl-mono tl-xs">{p.repo_path}</td>
                    <td className="tl-mono tl-xs">
                      {p.src_dir} / {p.tests_dir}
                    </td>
                    <td>
                      {isActive ? (
                        <StatusBadge tone="ok">Active</StatusBadge>
                      ) : (
                        <StatusBadge tone="neutral">Idle</StatusBadge>
                      )}
                    </td>
                    <td className="tl-actions">
                      <button
                        type="button"
                        className="tl-btn tl-btn-secondary tl-btn-xs"
                        onClick={() => onSelectProject(p)}
                        disabled={isActive}
                      >
                        {isActive ? "Selected" : "Set Active"}
                      </button>
                      <button
                        type="button"
                        className="tl-btn tl-btn-danger tl-btn-xs"
                        onClick={() => void handleDelete(p)}
                        disabled={busy}
                      >
                        Delete
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
