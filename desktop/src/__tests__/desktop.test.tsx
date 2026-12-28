import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "../App";
import { clearConnection, initConnectionFromRuntime, setConnection } from "../api/client";

interface RecordedCall {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: unknown;
}

const SAMPLE_PROJECT = {
  project_id: "PRJ-orderflow01",
  name: "OrderFlow",
  repo_path: "/repos/orderflow",
  src_dir: "src",
  tests_dir: "tests",
  created_at: "2026-12-26T00:00:00Z",
  last_opened_at: "2026-12-26T01:00:00Z",
  config: {},
};

const SECOND_PROJECT = {
  project_id: "PRJ-billing02",
  name: "BillingSvc",
  repo_path: "/repos/billing",
  src_dir: ".",
  tests_dir: "tests",
  created_at: "2026-12-26T00:00:00Z",
  last_opened_at: "2026-12-26T02:00:00Z",
  config: {},
};

const SAMPLE_INVESTIGATION = {
  investigation_id: "INV-abc123",
  project_id: "PRJ-orderflow01",
  base_rev: "HEAD~1",
  head_rev: "HEAD",
  report_sha256: "deadbeef12345678",
  status: "completed",
  created_at: "2026-12-26T01:30:00Z",
  findings_count: 2,
  contradictions_count: 0,
  classification_summary: { POTENTIAL_UNINTENDED_REGRESSION: 1 },
};

function makeFetchRouter(overrides?: Record<string, { status: number; data: unknown }>) {
  const calls: RecordedCall[] = [];
  let monitorRunning = false;

  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const urlStr = String(input);
    const parsedUrl = new URL(urlStr, "http://127.0.0.1:8765");
    const path = parsedUrl.pathname;
    const method = (init?.method || "GET").toUpperCase();
    const hdrs: Record<string, string> = {};
    if (init?.headers && typeof init.headers === "object" && !Array.isArray(init.headers)) {
      for (const [k, v] of Object.entries(init.headers as Record<string, string>)) {
        hdrs[k] = v;
      }
    }
    let body: unknown = undefined;
    if (typeof init?.body === "string" && init.body.length > 0) {
      body = JSON.parse(init.body);
    }
    calls.push({ method, url: `${path}${parsedUrl.search}`, headers: hdrs, body });

    const overrideKey = `${method} ${path}`;
    if (overrides && overrides[overrideKey]) {
      const ov = overrides[overrideKey];
      return new Response(JSON.stringify(ov.data), {
        status: ov.status,
        headers: { "Content-Type": "application/json" },
      });
    }

    const ok = (data: unknown, status = 200) =>
      new Response(JSON.stringify(data), {
        status,
        headers: { "Content-Type": "application/json" },
      });

    if (method === "GET" && path === "/api/health") {
      return ok({ status: "ok", version: "0.1.0" });
    }
    if (method === "GET" && path === "/api/v1/overview") {
      return ok({
        counts: {
          projects_count: 2,
          investigations_count: 1,
          activities_count: 3,
          reports_count: 1,
          drift_snapshots_count: 1,
        },
        recent_projects: [SAMPLE_PROJECT, SECOND_PROJECT],
        recent_investigations: [SAMPLE_INVESTIGATION],
        recent_activities: [
          {
            activity_id: "ACT-1",
            project_id: "PRJ-orderflow01",
            op_name: "investigations.run",
            status: "completed",
            started_at: "2026-12-26T01:30:00Z",
            finished_at: "2026-12-26T01:30:05Z",
            summary: "Completed investigation INV-abc123",
            details: {},
          },
        ],
        recent_reports: [],
        monitor: {
          running: monitorRunning,
          interval_s: 30,
          poll_count: 2,
          last_poll_at: "2026-12-26T01:20:00Z",
          last_error: null,
          watched_projects: 2,
          allow_execution: false,
        },
        version: "0.1.0",
      });
    }
    if (method === "GET" && path === "/api/v1/projects") {
      return ok({ projects: [SAMPLE_PROJECT, SECOND_PROJECT] });
    }
    if (method === "POST" && path === "/api/v1/projects") {
      const b = body as Record<string, string>;
      return ok(
        {
          project_id: "PRJ-new01",
          name: b.name || "NewRepo",
          repo_path: b.repo_path,
          src_dir: b.src_dir || ".",
          tests_dir: b.tests_dir || "tests",
          created_at: "2026-12-26T03:00:00Z",
          last_opened_at: "2026-12-26T03:00:00Z",
          config: {},
        },
        201,
      );
    }
    if (method === "DELETE" && path.startsWith("/api/v1/projects/")) {
      return ok({ deleted: true, project_id: path.split("/").pop() });
    }
    if (method === "GET" && path === "/api/v1/monitor/status") {
      return ok({
        running: monitorRunning,
        interval_s: 30,
        poll_count: 2,
        last_poll_at: null,
        last_error: null,
        watched_projects: 2,
        allow_execution: false,
      });
    }
    if (method === "POST" && path === "/api/v1/monitor/start") {
      monitorRunning = true;
      return ok({
        running: true,
        interval_s: (body as Record<string, number>)?.interval_s || 30,
        poll_count: 2,
        last_poll_at: null,
        last_error: null,
        watched_projects: 2,
        allow_execution: false,
      });
    }
    if (method === "POST" && path === "/api/v1/monitor/stop") {
      monitorRunning = false;
      return ok({
        running: false,
        interval_s: 30,
        poll_count: 2,
        last_poll_at: null,
        last_error: null,
        watched_projects: 2,
        allow_execution: false,
      });
    }
    if (method === "POST" && path === "/api/v1/analysis/check-expr") {
      return ok({
        expr_old: "x >= 10",
        expr_new: "x > 10",
        status: "DIFFERENT",
        solver_backend: "z3",
        verified_witness: { x: 10 },
      });
    }
    if (method === "POST" && path === "/api/v1/analysis/verify-refactor") {
      return ok({
        items: [
          {
            file: "src/calc.py",
            function: "fee",
            classification: "regression",
            verdict: { status: "DIFFERENT", verified_witness: { x: 10 } },
          },
        ],
        results: [],
      });
    }
    if (method === "POST" && path === "/api/v1/analysis/mine-domains") {
      return ok({ "calc.fee": { var_types: { x: "int" }, int_bounds: [0, 100] } });
    }
    if (method === "POST" && path === "/api/v1/analysis/pr") {
      return ok({
        repo_root: "/repos/orderflow",
        base_rev: "HEAD~1",
        head_rev: "HEAD",
        investigation_id: "INV-pr01",
        report_sha256: "cafebabe",
        findings_count: 1,
        contradictions_count: 0,
        classification_summary: {},
        predictive_impact: {},
        dependency_report: {},
        intent_assessments: [],
        sarif_summary: { total_results: 1 },
        sarif: { version: "2.1.0", runs: [] },
        investigation: {},
      });
    }
    if (method === "GET" && path === "/api/v1/investigations") {
      return ok({ investigations: [SAMPLE_INVESTIGATION] });
    }
    if (method === "GET" && path.startsWith("/api/v1/investigations/")) {
      return ok({ ...SAMPLE_INVESTIGATION, result: { investigation_id: SAMPLE_INVESTIGATION.investigation_id, nodes: [], edges: [] } });
    }
    if (method === "POST" && path === "/api/v1/investigations/run") {
      return ok({ investigation_id: "INV-run99", report_sha256: "998877", nodes: [], edges: [] });
    }
    if (method === "POST" && path === "/api/v1/capsule/export") {
      return ok({ capsule_id: "CAP-112233", capsule_sha256: "aa11bb22" });
    }
    if (method === "POST" && path === "/api/v1/capsule/replay") {
      return ok({
        capsule_id: "CAP-112233",
        integrity_ok: true,
        schema_ok: true,
        all_witnesses_confirmed: true,
        witnesses_replayed: 1,
      });
    }
    if (method === "POST" && path === "/api/v1/runtime/record") {
      return ok({ id: "RUN-1", runtime: { exit_status: 0 } });
    }
    if (method === "POST" && path === "/api/v1/runtime/history") {
      return ok({
        runs: [
          {
            id: "RUN-1",
            timestamp: "2026-12-26T00:10:00Z",
            runtime: { exit_status: 0, timestamp_utc: "2026-12-26T00:10:00Z" },
          },
        ],
      });
    }
    if (method === "POST" && path === "/api/v1/runtime/compare") {
      return ok({ labels: ["RUN-1", "RUN-2"], sections: { exceptions: [] } });
    }
    if (method === "POST" && path === "/api/v1/runtime/drift") {
      return ok({
        project_dir: "/repos/orderflow",
        baseline_label: "default",
        runs_compared: 3,
        regression_probability: 0.72,
        alerts: [
          {
            alert_id: "AL-1",
            metric: "duration_ms",
            severity: "high",
            baseline_value: 10,
            current_value: 35,
            delta: 25,
            summary: "Duration exceeded 2.0x baseline median",
          },
        ],
        domain_diffs: {},
        caveats: [],
      });
    }
    if (method === "POST" && path === "/api/v1/mutation/run") {
      return ok({ summary: { total: 4, killed: 3, survived: 1, assertion_killed_score: 75.0 }, results: [{ id: "M1" }] });
    }
    if (method === "POST" && path === "/api/v1/mutation/synth-tests") {
      return ok({ tests: [{ name: "test_m1" }], rendered: "def test_m1():\n    assert True\n", count: 1, verified_count: 1, out_path: null });
    }
    if (method === "POST" && path === "/api/v1/mutation/flakiness") {
      return ok({
        project_dir: "/repos/orderflow",
        runs_executed: 0,
        static_only: true,
        findings: [],
        static_hints: [{ kind: "randomness", file: "tests/test_a.py", lineno: 12 }],
        limitations: [],
      });
    }
    if (method === "POST" && path === "/api/v1/history/diff") {
      return ok({ commit_classification: "behaviour_changing", regression_candidates: ["fee"], expression_diffs: [] });
    }
    if (method === "POST" && path === "/api/v1/history/bisect") {
      return ok({ first_bad_commit: "deadbeef", verified_witness: { x: 10 }, reason: "diverged", steps: [] });
    }
    if (method === "POST" && path === "/api/v1/dependencies/analyze") {
      return ok({
        project_dir: "/repos/orderflow",
        dependencies: [{ name: "packaging", spec: ">=21.0", source: "pyproject.toml", installed_version: "26.4" }],
        findings: [{ package: "packaging", risk_kind: "minor_bump", severity: "low", summary: "Spec bumped" }],
        unused_or_missing: [],
        offline_mode: true,
        limitations: [],
      });
    }
    if (method === "POST" && path === "/api/v1/impact/analyze") {
      return ok({
        repo_root: "/repos/orderflow",
        base_rev: "HEAD~1",
        head_rev: "HEAD",
        file_scores: [{ file: "src/calc.py", score: 82.5 }],
        symbol_scores: [
          {
            symbol: "fee",
            file: "src/calc.py",
            lineno: 4,
            score: 82.5,
            risk_tier: "critical",
            factors: [
              { name: "ast_diff_magnitude", score: 80, weight: 0.2, detail: "body" },
              { name: "graph_blast_radius", score: 90, weight: 0.25, detail: "callers" },
            ],
            affected_tests: ["tests/test_calc.py"],
          },
        ],
        recommended_actions: ["Review fee boundary condition"],
        limitations: [],
      });
    }
    if (method === "GET" && path === "/api/v1/reports") {
      return ok({
        reports: [
          {
            report_id: "RPT-1",
            investigation_id: "INV-abc123",
            project_id: "PRJ-orderflow01",
            format: "html",
            file_path: "/tmp/report.html",
            sha256: "0123456789abcdef0123456789abcdef",
            created_at: "2026-12-26T01:40:00Z",
          },
        ],
      });
    }
    if (method === "POST" && path === "/api/v1/reports/generate") {
      const b = body as Record<string, string>;
      return ok({
        report_id: "RPT-2",
        investigation_id: b.investigation_id,
        project_id: b.project_id || null,
        format: b.format,
        file_path: b.out_path,
        sha256: "fedcba9876543210fedcba9876543210",
        created_at: "2026-12-26T02:00:00Z",
      });
    }
    if (method === "GET" && path === "/api/v1/activities") {
      return ok({
        activities: [
          {
            activity_id: "ACT-9",
            project_id: "PRJ-orderflow01",
            op_name: "monitor.change_detected",
            status: "completed",
            started_at: "2026-12-26T02:10:00Z",
            finished_at: "2026-12-26T02:10:01Z",
            summary: "AST change scan for OrderFlow",
            details: {},
          },
        ],
      });
    }
    if (method === "GET" && path === "/api/v1/settings") {
      return ok({
        settings: {
          theme: "dark",
          monitor_interval_s: 30,
          max_commits: 20,
          default_base_rev: "HEAD~1",
          read_only_default: true,
        },
      });
    }
    if (method === "PUT" && path === "/api/v1/settings") {
      return ok({ settings: (body as Record<string, unknown>)?.settings || body });
    }
    if (method === "POST" && path === "/api/v1/terminal/exec") {
      const b = body as Record<string, string>;
      return ok({
        returncode: 0,
        stdout: '{"status":"DIFFERENT"}',
        stderr: "",
        parsed_json: { status: "DIFFERENT" },
        args: b.command.split(" "),
        cwd: b.cwd || "/repos/orderflow",
      });
    }

    return ok({ error: `Unhandled mock route: ${overrideKey}` }, 404);
  });

  vi.stubGlobal("fetch", fetchMock);
  return { fetchMock, calls };
}

describe("TraceLens Desktop Frontend", () => {
  beforeEach(() => {
    clearConnection();
    delete window.__TAURI_INTERNALS__;
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("initializes via Tauri handshake and attaches Authorization Bearer token on /api/v1/* requests", async () => {
    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === "get_backend_handshake") {
        return { port: 9123, host: "127.0.0.1", token: "secret-tauri-tok", pid: 42, version: "0.1.0" };
      }
      throw new Error(`Unexpected invoke: ${cmd}`);
    });
    window.__TAURI_INTERNALS__ = {
      invoke: invokeMock as unknown as <T = unknown>(
        cmd: string,
        args?: Record<string, unknown>,
      ) => Promise<T>,
    };

    const { calls } = makeFetchRouter();
    const cfg = await initConnectionFromRuntime();
    expect(cfg.baseUrl).toBe("http://127.0.0.1:9123");
    expect(cfg.token).toBe("secret-tauri-tok");

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Healthy v0\.1\.0/i)).toBeInTheDocument();
    });

    const v1Calls = calls.filter((c) => c.url.startsWith("/api/v1/"));
    expect(v1Calls.length).toBeGreaterThan(0);
    for (const c of v1Calls) {
      expect(c.headers["Authorization"]).toBe("Bearer secret-tauri-tok");
    }
    const healthCall = calls.find((c) => c.url === "/api/health");
    expect(healthCall).toBeDefined();
    expect(healthCall?.headers["Authorization"]).toBeUndefined();
  });

  it("renders HTTP 401, 403, 400, and 500 error surfaces cleanly", async () => {
    setConnection({ baseUrl: "http://127.0.0.1:8765", token: "tok" });

    for (const [status, msg] of [
      [401, "Invalid bearer token"],
      [403, "Origin not allowed"],
      [400, "interactive=True is not supported"],
      [500, "Internal engine failure"],
    ] as const) {
      makeFetchRouter({
        "POST /api/v1/analysis/check-expr": { status, data: { error: msg, status } },
      });

      render(<App initialSection="analysis" />);
      fireEvent.click(screen.getByRole("button", { name: /Run Check Expr/i }));

      await waitFor(() => {
        const alert = screen.getByRole("alert");
        expect(alert).toHaveTextContent(`HTTP ${status}: ${msg}`);
      });
      cleanup();
    }
  });

  it("exercises Overview, Projects, active project propagation, and Monitor start/stop", async () => {
    setConnection({ baseUrl: "http://127.0.0.1:8765", token: "tok-123" });
    const { calls } = makeFetchRouter();

    render(<App initialSection="overview" />);

    await waitFor(() => {
      expect(screen.getByText("Workstation Overview")).toBeInTheDocument();
      expect(screen.getByText("INV-abc123")).toBeInTheDocument();
    });

    // Toggle monitor via Overview Start Monitor button
    const overviewSection = screen.getByRole("region", { name: "Overview" });
    fireEvent.click(within(overviewSection).getByRole("button", { name: /Start Monitor/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST" && c.url === "/api/v1/monitor/start")).toBe(true);
    });

    // Toggle monitor stop via Header button
    fireEvent.click(screen.getByRole("button", { name: "Header Monitor Toggle" }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "POST" && c.url === "/api/v1/monitor/stop")).toBe(true);
    });

    // Navigate to Projects & register + delete
    fireEvent.click(screen.getByRole("button", { name: /Projects/i }));
    await waitFor(() => expect(screen.getByText("Projects Registry")).toBeInTheDocument());

    fireEvent.change(screen.getByPlaceholderText("e.g. OrderFlow"), { target: { value: "SampleProj" } });
    fireEvent.change(screen.getByPlaceholderText("/path/to/repo"), { target: { value: "/repos/sample" } });
    fireEvent.click(screen.getByRole("button", { name: /Register Project/i }));

    await waitFor(() => {
      const regCall = calls.find((c) => c.method === "POST" && c.url === "/api/v1/projects");
      expect(regCall?.body).toMatchObject({
        name: "SampleProj",
        repo_path: "/repos/sample",
        src_dir: ".",
        tests_dir: "tests",
      });
    });

    // Active project switcher propagates to Impact section
    const picker = screen.getByLabelText("Active Project") as HTMLSelectElement;
    fireEvent.change(picker, { target: { value: "PRJ-billing02" } });

    fireEvent.click(screen.getByRole("button", { name: /Impact/i }));
    await waitFor(() => expect(screen.getByText(/Predictive Change-Impact/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Analyze Impact/i }));

    await waitFor(() => {
      const impCall = calls.find((c) => c.method === "POST" && c.url === "/api/v1/impact/analyze");
      expect(impCall?.body).toMatchObject({
        project_id: "PRJ-billing02",
        repo: "/repos/billing",
      });
    });

    // Delete project button works
    fireEvent.click(screen.getByRole("button", { name: /Projects/i }));
    await waitFor(() => expect(screen.getByText("Projects Registry")).toBeInTheDocument());
    const deleteButtons = screen.getAllByRole("button", { name: "Delete" });
    fireEvent.click(deleteButtons[0]);
    await waitFor(() => {
      expect(calls.some((c) => c.method === "DELETE" && c.url.startsWith("/api/v1/projects/"))).toBe(true);
    });
  });

  it("wires Analysis, Investigations, Capsules, Runtime, Mutation, History, Dependencies, Reports, Activity Centre, Settings, and Terminal", async () => {
    setConnection({ baseUrl: "http://127.0.0.1:8765", token: "tok-all" });
    const { calls } = makeFetchRouter();

    render(<App initialSection="analysis" />);
    await waitFor(() => expect(screen.getByText("Semantic & PR Analysis")).toBeInTheDocument());

    // 1. Analysis: check-expr, verify-refactor, mine-domains, pr
    fireEvent.click(screen.getByRole("button", { name: /Run Check Expr/i }));
    fireEvent.click(screen.getByRole("button", { name: /Verify Refactor/i }));
    fireEvent.click(screen.getByRole("button", { name: /Mine Domains/i }));
    fireEvent.click(screen.getByRole("button", { name: /Analyze PR/i }));

    await waitFor(() => {
      expect(calls.some((c) => c.url === "/api/v1/analysis/check-expr")).toBe(true);
      expect(calls.some((c) => c.url === "/api/v1/analysis/verify-refactor")).toBe(true);
      expect(calls.some((c) => c.url === "/api/v1/analysis/mine-domains")).toBe(true);
      expect(calls.some((c) => c.url === "/api/v1/analysis/pr")).toBe(true);
    });

    // 2. Investigations + Capsules
    fireEvent.click(screen.getByRole("button", { name: /Investigations/i }));
    await waitFor(() => expect(screen.getByText(/Investigations & Capsules/i)).toBeInTheDocument());

    fireEvent.click(screen.getByLabelText(/Check Drift/i));
    fireEvent.click(screen.getByLabelText(/Dependencies \(--include-dependencies\)/i));
    fireEvent.click(screen.getByRole("button", { name: /Run Investigation/i }));

    await waitFor(() => {
      const invRun = calls.find((c) => c.url === "/api/v1/investigations/run");
      expect(invRun?.body).toMatchObject({
        read_only: true,
        check_drift: true,
        include_dependencies: true,
      });
    });

    fireEvent.click(screen.getByRole("button", { name: "Inspect" }));
    await waitFor(() => {
      expect(calls.some((c) => c.url === "/api/v1/investigations/INV-abc123")).toBe(true);
    });

    fireEvent.change(screen.getByLabelText("Capsule Output Path"), {
      target: { value: "/tmp/out.tlcapsule.json" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Export Capsule/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.url === "/api/v1/capsule/export")).toBe(true);
    });

    fireEvent.click(screen.getByLabelText(/Authorize test execution/i));
    fireEvent.click(screen.getByRole("button", { name: /Replay Capsule/i }));
    await waitFor(() => {
      const repCall = calls.find((c) => c.url === "/api/v1/capsule/replay");
      expect(repCall?.body).toMatchObject({
        capsule_path: "/tmp/out.tlcapsule.json",
        authorize_exec: true,
      });
    });

    // 3. Runtime & Drift
    fireEvent.click(screen.getByRole("button", { name: /^Runtime/i }));
    await waitFor(() => expect(screen.getByText(/Runtime Tracing & Behavioural Drift/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Record Runtime Trace/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/v1/runtime/record")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: /Load Runtime History/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.url === "/api/v1/runtime/history")).toBe(true);
      expect(screen.getByText("2026-12-26T00:10:00Z")).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Compare Runs/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/v1/runtime/compare")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: /Capture Baseline/i }));
    await waitFor(() => {
      const driftCalls = calls.filter((c) => c.url === "/api/v1/runtime/drift");
      expect(driftCalls.some((c) => (c.body as Record<string, unknown>)?.capture_baseline === true)).toBe(true);
    });
    fireEvent.click(screen.getByRole("button", { name: /Detect Drift/i }));
    await waitFor(() => {
      const driftCalls = calls.filter((c) => c.url === "/api/v1/runtime/drift");
      expect(driftCalls.some((c) => (c.body as Record<string, unknown>)?.capture_baseline === false)).toBe(true);
    });

    // 4. Mutation, Synth Tests & Flakiness
    fireEvent.click(screen.getByRole("button", { name: /^Mutation/i }));
    await waitFor(() => expect(screen.getByText(/Mutation Testing, Test Synthesis/i)).toBeInTheDocument());
    fireEvent.change(screen.getByPlaceholderText("e.g. 80.0"), { target: { value: "80.0" } });
    fireEvent.click(screen.getByRole("button", { name: /Run Mutation Testing/i }));
    await waitFor(() => {
      const mutCall = calls.find((c) => c.url === "/api/v1/mutation/run");
      expect(mutCall?.body).toMatchObject({ min_score: 80 });
      expect(screen.getByText(/Assertion Score: 75/i)).toBeInTheDocument();
    });
    fireEvent.click(screen.getByRole("button", { name: /Synthesize Tests/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/v1/mutation/synth-tests")).toBe(true));
    fireEvent.click(screen.getByRole("button", { name: /Analyze Flakiness/i }));
    await waitFor(() => {
      const flk = calls.find((c) => c.url === "/api/v1/mutation/flakiness");
      expect(flk?.body).toMatchObject({ static_only: true, runs: 3, runner: "auto" });
    });

    // 5. History (Diff & Bisect)
    fireEvent.click(screen.getByRole("button", { name: /^History/i }));
    await waitFor(() => expect(screen.getByText(/Historical Intelligence/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Run History Diff/i }));
    await waitFor(() => expect(calls.some((c) => c.url === "/api/v1/history/diff")).toBe(true));
    fireEvent.change(screen.getByPlaceholderText("pricing.py"), { target: { value: "src/calc.py" } });
    fireEvent.change(screen.getByPlaceholderText("tier_fee"), { target: { value: "fee" } });
    fireEvent.click(screen.getByRole("button", { name: /Run Semantic Bisect/i }));

    await waitFor(() => {
      const bis = calls.find((c) => c.url === "/api/v1/history/bisect");
      expect(bis?.body).toMatchObject({ file: "src/calc.py", func: "fee" });
    });

    // 6. Dependencies
    fireEvent.click(screen.getByRole("button", { name: /^Dependencies/i }));
    await waitFor(() => expect(screen.getByText(/Dependency Behaviour Intelligence/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Analyze Dependencies/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.url === "/api/v1/dependencies/analyze")).toBe(true);
      expect(screen.getAllByText("packaging").length).toBeGreaterThanOrEqual(2);
    });

    // 7. Reports
    fireEvent.click(screen.getByRole("button", { name: /^Reports/i }));
    await waitFor(() => expect(screen.getByText(/Reports & Exports/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Generate Report/i }));
    await waitFor(() => {
      const gen = calls.find((c) => c.url === "/api/v1/reports/generate");
      expect(gen?.body).toMatchObject({ investigation_id: "INV-abc123", format: "html" });
    });

    // 8. Activity Centre
    fireEvent.click(screen.getByRole("button", { name: /Activity Centre/i }));
    await waitFor(() => expect(screen.getByText("monitor.change_detected")).toBeInTheDocument());

    // 9. Settings
    fireEvent.click(screen.getByRole("button", { name: /^Settings/i }));
    await waitFor(() => expect(screen.getByText(/Workstation Settings/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Save Settings/i }));
    await waitFor(() => {
      expect(calls.some((c) => c.method === "PUT" && c.url === "/api/v1/settings")).toBe(true);
    });

    // 10. Integrated Terminal
    fireEvent.click(screen.getByRole("button", { name: /Integrated Terminal/i }));
    await waitFor(() => expect(screen.getByText(/Integrated TraceLens Terminal/i)).toBeInTheDocument());
    fireEvent.click(screen.getByRole("button", { name: /Run Command/i }));
    await waitFor(() => {
      const term = calls.find((c) => c.url === "/api/v1/terminal/exec");
      expect(term?.body).toMatchObject({
        command: 'check-expr "x >= 10" "x > 10" --type x=int --json',
        cwd: "/repos/orderflow",
      });
      expect(screen.getByText(/Exit Code: 0/i)).toBeInTheDocument();
    });
  });
});
