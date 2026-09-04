/**
 * Verdict-grade invariant-probe binding.
 *
 * File paths are intentionally absent from these predicates. A file match is
 * useful for scheduling and prompt relevance, but one file can contain many
 * unrelated claims and therefore cannot bind proof to a finding.
 */
export interface ProbeBinding {
  targetIds: string[];
  targetFiles: string[];
  claimIds: string[];
  findingIds: string[];
  expectedTests: string[];
  assertionIds: string[];
  polarity: 'failure-proves-violation' | 'diagnostic-only';
}

export interface ProbeBindingSubject {
  id: string;
  claimId?: string;
  invariantTargetId?: string;
}

export function hasExplicitVerdictBinding(binding: ProbeBinding): boolean {
  return binding.targetIds.length > 0 ||
    binding.claimIds.length > 0 ||
    binding.findingIds.length > 0;
}

export function probeBindingMatchesFinding(
  binding: ProbeBinding,
  finding: ProbeBindingSubject,
): boolean {
  if (binding.findingIds.includes(finding.id)) return true;
  if (finding.claimId && binding.claimIds.includes(finding.claimId)) return true;
  return Boolean(
    finding.invariantTargetId && binding.targetIds.includes(finding.invariantTargetId),
  );
}
