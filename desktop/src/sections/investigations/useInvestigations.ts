import { useCallback, useEffect, useState } from "react";
import {
  apiClient,
  CapsuleExportResponse,
  CapsuleReplayResponse,
  InvestigationSummary,
  ProjectRecord,
} from "../../api/client";
import { buildRepoPayload, formatApiError } from "../common";

export interface RunInvestigationInput {
  repo: string;
  base: string;
  head: string;
  src: string;
  tests: string;
  entry: string;
  intent: string;
  exportCapPath: string;
  maxCommits: string;
  readOnly: boolean;
  checkDrift: boolean;
  includeFlakiness: boolean;
  runFlakiness: boolean;
  includeDependencies: boolean;
  runRuntime: boolean;
  runMutation: boolean;
  synthTests: boolean;
  bisect: boolean;
}

export function useInvestigations(activeProject?: ProjectRecord | null) {
  const [investigations, setInvestigations] = useState<InvestigationSummary[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loadingList, setLoadingList] = useState(false);
  const [runBusy, setRunBusy] = useState(false);
  const [capBusy, setCapBusy] = useState(false);
  const [capExportRes, setCapExportRes] = useState<CapsuleExportResponse | null>(null);
  const [capReplayRes, setCapReplayRes] = useState<CapsuleReplayResponse | null>(null);

  const loadInvestigations = useCallback(async () => {
    setLoadingList(true);
    setError(null);
    try {
      const res = await apiClient.listInvestigations(activeProject?.project_id);
      setInvestigations(res.investigations || []);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setLoadingList(false);
    }
  }, [activeProject?.project_id]);

  useEffect(() => {
    void loadInvestigations();
  }, [loadInvestigations]);

  const runInvestigation = async (input: RunInvestigationInput): Promise<string | null> => {
    setRunBusy(true);
    setError(null);
    try {
      const res = await apiClient.runInvestigation({
        ...buildRepoPayload(activeProject ?? null, input.repo),
        base: input.base.trim() || "HEAD",
        head: input.head.trim() || "HEAD",
        src: input.src.trim() || ".",
        tests: input.tests.trim() || "tests",
        entry: input.entry.trim() || undefined,
        intent: input.intent.trim() || undefined,
        read_only: input.readOnly,
        check_drift: input.checkDrift,
        include_flakiness: input.includeFlakiness,
        run_flakiness: input.runFlakiness,
        include_dependencies: input.includeDependencies,
        run_runtime: input.runRuntime,
        run_mutation: input.runMutation,
        synth_tests: input.synthTests,
        bisect: input.bisect,
        max_commits: Number(input.maxCommits) || 20,
        export_capsule_path: input.exportCapPath.trim() || undefined,
      });
      setSelectedDetail(res);
      await loadInvestigations();
      return typeof res.investigation_id === "string" ? res.investigation_id : null;
    } catch (err) {
      setError(formatApiError(err));
      return null;
    } finally {
      setRunBusy(false);
    }
  };

  const inspectInvestigation = async (invId: string): Promise<void> => {
    setError(null);
    try {
      const detail = await apiClient.getInvestigation(invId);
      setSelectedDetail(detail.result || detail);
    } catch (err) {
      setError(formatApiError(err));
    }
  };

  const exportCapsule = async (
    investigationId: string,
    outPath: string,
    baseRev: string,
    headRev: string,
  ): Promise<boolean> => {
    setCapBusy(true);
    setError(null);
    try {
      const res = await apiClient.exportCapsule({
        investigation_id: investigationId.trim() || undefined,
        out_path: outPath.trim(),
        base_rev: baseRev.trim() || undefined,
        head_rev: headRev.trim() || undefined,
      });
      setCapExportRes(res);
      return true;
    } catch (err) {
      setError(formatApiError(err));
      return false;
    } finally {
      setCapBusy(false);
    }
  };

  const replayCapsule = async (capsulePath: string, authorizeExec: boolean, repoRoot: string): Promise<void> => {
    setCapBusy(true);
    setError(null);
    try {
      const res = await apiClient.replayCapsule({
        capsule_path: capsulePath.trim(),
        authorize_exec: authorizeExec,
        repo_root: repoRoot.trim() || undefined,
      });
      setCapReplayRes(res);
    } catch (err) {
      setError(formatApiError(err));
    } finally {
      setCapBusy(false);
    }
  };

  return {
    investigations, selectedDetail, error, setError, loadingList, runBusy, capBusy,
    capExportRes, capReplayRes, loadInvestigations, runInvestigation, inspectInvestigation,
    exportCapsule, replayCapsule,
  };
}
