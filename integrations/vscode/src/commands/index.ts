import { buildImpactArgs, buildInvestigateArgs, buildPrAnalyzeArgs } from "../cli";
import { parseImpactFindings, parseInvestigationFindings, parsePrAnalyzeFindings } from "../parsers";
import type {
  NormalizedFinding,
  RawImpactPayload,
  RawInvestigationPayload,
  RawPrAnalyzePayload,
  TraceLensCliConfig,
} from "../types";

export interface CommandSpec {
  id: string;
  label: string;
  buildArgs: (root: string, cfg: TraceLensCliConfig) => string[];
  parse: (payload: unknown) => NormalizedFinding[];
}

export const TRACELENS_COMMANDS: CommandSpec[] = [
  {
    id: "tracelens.investigate",
    label: "Investigation",
    buildArgs: buildInvestigateArgs,
    parse: (raw) => parseInvestigationFindings((raw || {}) as RawInvestigationPayload, "investigate"),
  },
  {
    id: "tracelens.impact",
    label: "Predictive Impact",
    buildArgs: buildImpactArgs,
    parse: (raw) => parseImpactFindings((raw || {}) as RawImpactPayload, "impact"),
  },
  {
    id: "tracelens.prAnalyze",
    label: "PR Analysis",
    buildArgs: buildPrAnalyzeArgs,
    parse: (raw) => parsePrAnalyzeFindings((raw || {}) as RawPrAnalyzePayload),
  },
];
