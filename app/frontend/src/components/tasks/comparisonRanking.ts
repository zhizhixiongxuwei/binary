type Coverage = { sourceCoverage: number; targetCoverage: number }

type RankableRun = {
  id: string
  status: string
  batchPosition?: number
  result?: Coverage
}

export function hasComparableResult<T extends RankableRun>(run: T): run is T & { result: Coverage } {
  return run.status === 'complete' && run.result !== undefined
}

export function rankComparisonRuns<T extends RankableRun>(runs: T[]): T[] {
  return [...runs].sort((left, right) => {
    const leftComparable = hasComparableResult(left)
    const rightComparable = hasComparableResult(right)
    if (leftComparable !== rightComparable) return leftComparable ? -1 : 1
    if (leftComparable && rightComparable) {
      const score = right.result.sourceCoverage - left.result.sourceCoverage
        || right.result.targetCoverage - left.result.targetCoverage
      if (score !== 0) return score
    }
    return (left.batchPosition ?? Number.MAX_SAFE_INTEGER) - (right.batchPosition ?? Number.MAX_SAFE_INTEGER)
      || left.id.localeCompare(right.id)
  })
}
