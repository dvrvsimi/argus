/**
 * MCP Knowledge Base Search Tool
 *
 * Search Argus knowledge base for vulnerability patterns, exploits, and audit heuristics.
 */

import {
  loadVulnTypeStats,
  getExploitsByType,
  loadDetailedExploit,
  hunterDetailedExploits,
} from '../../knowledge/loader.js';

// ─── Schema ─────────────────────────────────────────────────────────────────

const searchVulnerabilityPatternsSchema = {
  type: 'object' as const,
  properties: {
    query: {
      type: 'string',
      description:
        'Search query (e.g., "reentrancy", "flash loan", "oracle manipulation", "access control")',
    },
    chain: {
      type: 'string',
      enum: ['evm', 'solana', 'stellar'],
      description: 'Filter by blockchain',
    },
    limit: {
      type: 'number',
      default: 10,
      description: 'Max results to return',
    },
    include_exploits: {
      type: 'boolean',
      default: true,
      description: 'Include real-world exploit examples',
    },
  },
  required: ['query'],
};

// ─── Tool Definition ────────────────────────────────────────────────────────

export const searchVulnerabilityPatternsTool = {
  name: 'search_vulnerability_patterns',

  description: `Search Argus knowledge sources for vulnerability patterns and exploit-class heuristics.

The checked-in source currently contains a compact built-in casebook plus any
local/generated knowledge modules available in this installation. Treat results
as retrieval hints, not as authoritative exploit proof.

Use this to:
- Understand common attack patterns before auditing
- Find similar exploits to a vulnerability you've found
- Get detection heuristics for specific vulnerability types
- Learn from historical incidents`,

  inputSchema: searchVulnerabilityPatternsSchema,

  async handler(args: {
    query: string;
    chain?: 'evm' | 'solana' | 'stellar';
    limit?: number;
    include_exploits?: boolean;
  }): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
    const { query, chain, limit = 10, include_exploits = true } = args;
    const normalizedQuery = query.toLowerCase();

    try {
      const results: {
        vulnerability_types: Array<{
          type: string;
          incident_count: number;
          total_loss_usd: number;
          top_exploits?: Array<{
            project: string;
            date: string;
            loss_usd?: number;
            chain?: string;
          }>;
        }>;
        matching_exploits?: Array<{
          id: string;
          project: string;
          date: string;
          vulnerability_type: string;
          loss_amount: string;
          loss_usd?: number;
          chain?: string;
          tags: string[];
        }>;
        detailed_analyses?: Array<{
          project: string;
          chain: string;
          loss_usd: number;
          root_cause: string;
          broken_assumption: string;
          detection_patterns: string[];
          mitigations: string[];
        }>;
        query_info: {
          query: string;
          chain_filter?: string;
          results_count: number;
          data_source: string;
        };
      } = {
        vulnerability_types: [],
        query_info: {
          query,
          chain_filter: chain,
          results_count: 0,
          data_source: 'built-in compatibility casebook',
        },
      };

      // 1. Search vulnerability type statistics
      const vulnStats = await loadVulnTypeStats();
      const matchingTypes = vulnStats
        .filter((s) => {
          const typeMatch = s.type.toLowerCase().includes(normalizedQuery);
          return typeMatch && s.count > 0;
        })
        .sort((a, b) => b.totalLossUSD - a.totalLossUSD)
        .slice(0, 5);

      results.vulnerability_types = matchingTypes.map((s) => ({
        type: s.type,
        incident_count: s.count,
        total_loss_usd: s.totalLossUSD,
        top_exploits: include_exploits
          ? s.examples.slice(0, 3).map((e) => ({
              project: e.project,
              date: e.date,
              loss_usd: e.lossUSD,
            }))
          : undefined,
      }));

      // 2. Search exploits if requested
      if (include_exploits) {
        const exploits = await getExploitsByType(query);
        let filteredExploits = exploits;

        // Apply chain filter if specified
        if (chain) {
          filteredExploits = exploits.filter((e) => {
            const eChain = e.chain?.toLowerCase() || '';
            if (chain === 'evm') {
              return (
                eChain.includes('eth') ||
                eChain.includes('bsc') ||
                eChain.includes('polygon') ||
                eChain.includes('arbitrum') ||
                eChain.includes('optimism') ||
                eChain.includes('avalanche') ||
                eChain.includes('fantom') ||
                eChain === '' // Default to EVM if no chain specified
              );
            }
            return eChain.includes(chain);
          });
        }

        results.matching_exploits = filteredExploits
          .filter((e) => e.lossUSD && e.lossUSD > 0 && e.lossUSD < 1e12)
          .sort((a, b) => (b.lossUSD || 0) - (a.lossUSD || 0))
          .slice(0, limit)
          .map((e) => ({
            id: e.id,
            project: e.project,
            date: e.date,
            vulnerability_type: e.vulnerabilityType,
            loss_amount: e.lossAmount,
            loss_usd: e.lossUSD,
            chain: e.chain,
            tags: e.tags,
          }));
      }

      // 3. Check for detailed exploit analyses
      const detailedNames: string[] = [];
      for (const [hunter, names] of Object.entries(hunterDetailedExploits)) {
        if (hunter.includes(normalizedQuery) || normalizedQuery.includes(hunter)) {
          detailedNames.push(...names);
        }
      }

      if (detailedNames.length > 0) {
        results.detailed_analyses = [];
        for (const name of detailedNames.slice(0, 3)) {
          const detailed = await loadDetailedExploit(name);
          if (detailed) {
            results.detailed_analyses.push({
              project: detailed.project,
              chain: detailed.chain,
              loss_usd: detailed.lossUSD,
              root_cause: detailed.rootCause.summary,
              broken_assumption: detailed.rootCause.brokenAssumption,
              detection_patterns: detailed.detectionPatterns.map((p) => p.pattern),
              mitigations: detailed.mitigations,
            });
          }
        }
      }

      // Update results count
      results.query_info.results_count =
        results.vulnerability_types.length +
        (results.matching_exploits?.length || 0) +
        (results.detailed_analyses?.length || 0);

      return {
        content: [{ type: 'text', text: JSON.stringify(results, null, 2) }],
      };
    } catch (error) {
      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                error: 'Search failed',
                message: error instanceof Error ? error.message : String(error),
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }
  },
};
