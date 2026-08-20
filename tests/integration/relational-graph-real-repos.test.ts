/**
 * Offline relational-pipeline integration fixture.
 *
 * This used to depend on one operator checkout under test/vulnerable-repos and
 * silently skip elsewhere. The synthetic sources retain the load-bearing
 * presentPOI -> _resizeAllocation reach shape without reading acquired code.
 */

import { describe, expect, it } from 'vitest';

import { runRelationalPipeline } from '../../src/context/relational-pipeline.js';

const REPO = '/synthetic/relational-fixture';
const files = [
  {
    path: 'contracts/AllocationHandler.sol',
    content: `
      library AllocationHandler {
        function presentPOI(uint256 allocation) public pure returns (uint256) {
          return _resizeAllocation(allocation);
        }

        function _resizeAllocation(uint256 allocation) internal pure returns (uint256) {
          return allocation + 1;
        }
      }
    `,
  },
  {
    path: 'contracts/RewardsManager.sol',
    content: `
      contract RewardsManager {
        function takeRewards(uint256 rewards) external pure returns (uint256) {
          return rewards;
        }
      }
    `,
  },
  {
    path: 'contracts/SubgraphService.sol',
    content: `
      contract SubgraphService {
        function collect(uint256 amount) external pure returns (uint256) {
          return amount;
        }
      }
    `,
  },
];

describe('relational pipeline — synthetic reach-edge fixture', () => {
  it('keeps the low-rank internal sink visible in the chain-hunter slice', async () => {
    const result = await runRelationalPipeline({
      repoRoot: REPO,
      files,
      hunters: ['chain-hunter'],
      forceFallback: true,
      logger: () => {},
    });

    const allNodeIds = [...result.graph.nodes.keys()];
    expect(allNodeIds.some((id) => id.includes('presentPOI'))).toBe(true);
    expect(allNodeIds.some((id) => id.includes('_resizeAllocation'))).toBe(true);
    expect(allNodeIds.some((id) => id.includes('takeRewards'))).toBe(true);

    const slice = result.contextByHunter['chain-hunter']?.injectionText ?? '';
    expect(slice).toContain('presentPOI');
    expect(slice).toMatch(/_?resizeAllocation/);
    expect(result.graph.edges.some((edge) => edge.kind === 'reaches')).toBe(true);
  });

  it('reports complete extraction statistics without external dependencies', async () => {
    const result = await runRelationalPipeline({
      repoRoot: REPO,
      files,
      hunters: ['chain-hunter'],
      forceFallback: true,
      logger: () => {},
    });

    expect(result.stats.extractionMs).toBeLessThan(5_000);
    expect(result.stats.extractorCounts.fallback ?? 0).toBeGreaterThan(0);
    expect(result.stats.totalFiles).toBe(files.length);
  });
});
