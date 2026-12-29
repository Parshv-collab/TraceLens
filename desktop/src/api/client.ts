import { investigationsApi } from "./investigationsApi";
import { projectsApi } from "./projectsApi";
import { telemetryApi } from "./telemetryApi";
import { terminalApi } from "./terminalApi";

export * from "./types";
export {
  ApiError,
  clearConnection,
  getConnection,
  initConnectionFromRuntime,
  request,
  setConnection,
} from "./http";

export const apiClient = {
  ...projectsApi,
  ...investigationsApi,
  ...telemetryApi,
  ...terminalApi,
};
