/**
 * MCP Finding Details Tool
 *
 * Retrieves full details for a specific finding from a completed audit.
 */

import { getAuditFromCacheOrDisk } from './audit.js';
import {
  effectiveFindingExcluded,
  effectiveFindingExclusionReason,
} from '../../verify/evidence-ledger.js';

// ─── Schema ─────────────────────────────────────────────────────────────────

const getFindingDetailsSchema = {
  type: 'object' as const,
  properties: {
    audit_id: {
      type: 'string',
      description: 'The audit ID returned from audit_codebase',
    },
    finding_id: {
      type: 'string',
      description: 'The finding ID (e.g., REENT-001, ACC-003)',
    },
  },
  required: ['audit_id', 'finding_id'],
};

// ─── Tool Definition ────────────────────────────────────────────────────────

export const getFindingDetailsTool = {
  name: 'get_finding_details',

  description: `Get full details for a specific security finding.

Returns:
- Complete vulnerability description
- Affected code locations with line numbers
- Exploit scenario and prerequisites
- Code snippets showing the vulnerable pattern
- Recommended fixes
- Related CWE references

Use after audit_codebase to drill into specific findings.`,

  inputSchema: getFindingDetailsSchema,

  async handler(args: {
    audit_id: string;
    finding_id: string;
  }): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
    const { audit_id, finding_id } = args;

    // Look up audit in cache
    const cachedAudit = await getAuditFromCacheOrDisk(audit_id);

    if (!cachedAudit) {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                error: 'Audit not found',
                message: `No audit found with ID '${audit_id}'. Audits are cached in memory during the MCP session.`,
                suggestion: 'Run audit_codebase first to generate findings.',
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }

    if (cachedAudit.status === 'running') {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                error: 'Audit still running',
                message: `Audit '${audit_id}' is still in progress.`,
                suggestion: 'Wait for the audit to complete before querying findings.',
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }

    if (cachedAudit.status === 'failed') {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                error: 'Audit failed',
                message: `Audit '${audit_id}' failed: ${cachedAudit.error}`,
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }

    // Find the specific finding
    const finding = cachedAudit.findings.find((f) => f.id === finding_id);

    if (!finding) {
      const availableIds = cachedAudit.findings.map((f) => f.id);
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                error: 'Finding not found',
                message: `No finding with ID '${finding_id}' in audit '${audit_id}'.`,
                available_findings: availableIds,
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }

    // Return full finding details (FindingV2 structure)
    const details = {
      finding_id: finding.id,
      audit_id,

      // Classification
      type: finding.type,
      severity: finding.severity,
      confidence: finding.confidence,
      cwe_id: finding.cweId,

      // Location
      chain: finding.chain,
      file: finding.file,
      lines: finding.lines,
      function: finding.function,

      // Evidence
      description: finding.description,
      code_snippet: finding.codeSnippet,
      source: finding.source,
      sink: finding.sink,
      data_flow: finding.dataFlow,

      // Analysis
      broken_assumption: finding.brokenAssumption,
      exploit_scenario: finding.exploitScenario,
      prerequisites: finding.prerequisites,

      // Falsification (FindingV2)
      falsification: finding.falsification,
      derived: finding.derived,

      // Remediation
      recommendation: finding.recommendation,
      references: finding.references,

      // Status
      validated: finding.validated,
      excluded: effectiveFindingExcluded(finding),
      exclusion_reason: effectiveFindingExclusionReason(finding),

      // Related
      related_findings: finding.relatedFindings,
    };

    return {
      content: [{ type: 'text', text: JSON.stringify(details, null, 2) }],
    };
  },
};
