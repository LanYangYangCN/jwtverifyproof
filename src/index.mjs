// L6：公共 API 汇总（纯 re-export）。
export { VERSION } from './version.mjs';
export { UsageError, PolicyError, ScenarioError, ERR_USAGE, ERR_POLICY, ERR_SCENARIO } from './errors.mjs';
export {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses,
} from './verdict.mjs';
export {
  RULES, RULES_BY_CODE, RULE_ORDER, BREACH_CODES, WITNESS_KINDS, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding,
} from './rules.mjs';
export {
  ALGORITHMS, HMAC_ALGS, ASYM_ALGS, SIGNATURES, isKnownAlg, isHmacAlg, isAsymAlg,
  base64url, canonicalClaims, canonicalHeader, compactToken,
} from './token.mjs';
export {
  SCHEMA, SECTIONS, OPAQUE, SAFE_LEEWAY_SEC, DIAL_SPECS, DEFAULTS, DIAL_NAMES, LIST_DIAL_NAMES, ENUM_DIAL_NAMES,
  BOOL_DIAL_NAMES, INT_DIAL_NAMES, validatePolicy, opaqueDials, getDial, setDial, clonePolicy,
} from './policy.mjs';
export {
  DIAL_DEFAULTS, effectiveDial, allowOf, configOf, normalizeScenario, verify,
} from './engine.mjs';
export { provePolicy, acceptingPathExists } from './proof.mjs';
export {
  KIND_OF_CODE, ALL_DIALS, NOW, EXPECTED_AUDIENCE, EXPECTED_ISSUER, OTHER_AUDIENCE, EVIL_ISSUER, ATTACKER_JKU,
  TRAVERSAL_KID, isDeviant, resetDial, isolateDial, acceptingToken, collectWitnesses,
} from './witness.mjs';
export { OBLIGATION_CODES, CODE_TO_OBLIGATION, auditPolicy, crossCheck } from './audit.mjs';
export {
  render, renderText, renderJson, renderMarkdown, scenarioLabel, claimsLabel, observationLabel, layerShort,
  VERDICT_MARK, severityTag,
} from './report.mjs';
export {
  USAGE, parseArgs, loadPolicy, run, renderRules, renderExplain,
} from './cli.mjs';
