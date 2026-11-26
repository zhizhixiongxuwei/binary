import { describe, expect, it } from 'vitest'
import { hasComparableResult, rankComparisonRuns } from './comparisonRanking'

function complete(id: string, batchPosition: number, sourceCoverage: number, targetCoverage: number) {
  return { id, batchPosition, status: 'complete', result: { sourceCoverage, targetCoverage } }
}

describe('batch comparison ranking', () => {
  it('uses source coverage, target coverage, and input order while leaving other runs unranked', () => {
    const runs = [
      complete('equal-later', 7, 0.9, 0.8),
      { id: 'failed', batchPosition: 2, status: 'failed' },
      complete('higher-source', 6, 0.95, 0.75),
      complete('equal-earlier', 5, 0.9, 0.8),
      { id: 'queued', batchPosition: 1, status: 'queued' },
      complete('higher-target', 8, 0.9, 0.85),
      { id: 'missing-result', batchPosition: 3, status: 'complete' },
      complete('zero', 4, 0, 0),
    ]
    const ranking = rankComparisonRuns(runs)
    expect(ranking.map((run) => run.id)).toEqual([
      'higher-source', 'higher-target', 'equal-earlier', 'equal-later', 'zero',
      'queued', 'failed', 'missing-result',
    ])
    expect(ranking.filter(hasComparableResult)).toHaveLength(5)
    expect(runs[0]?.id).toBe('equal-later')
  })
})
