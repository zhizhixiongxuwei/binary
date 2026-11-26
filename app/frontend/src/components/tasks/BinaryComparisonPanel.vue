<script setup lang="ts">
import { computed, onScopeDispose, ref, shallowRef } from 'vue'

import { requestLiveJSON } from '@/api/live/client'
import CodeComparisonPanel from '@/components/tasks/CodeComparisonPanel.vue'
import { hasComparableResult, rankComparisonRuns } from '@/components/tasks/comparisonRanking'
import { formatBytes, formatDateTime } from '@/utils/formatters'
import { createIdempotencyKey } from '@/utils/idempotency'

type Candidate = {
  id: string
  displayName: string
  sizeBytes: number
}

type ComparisonRun = {
  id: string
  targetTaskId: string
  targetName: string
  status: string
  createdAt: string
  batchId?: string
  batchPosition?: number
  batchSize?: number
  errorCode?: string
  result?: {
    identical: boolean
    matchedBytes: number
    sourceCoverage: number
    targetCoverage: number
    matches: { sourceOffset: number; targetOffset: number; sizeBytes: number }[]
    intelHex?: {
      status: string
      matchedBytes: number
      sourceCoverage: number
      targetCoverage: number
    }
  }
}

const props = defineProps<{ taskId: string; canSubmit: boolean }>()
const taskPath = `/tasks/${encodeURIComponent(props.taskId)}`
const comparisonsPath = `${taskPath}/comparisons`
const panelOpen = ref(false)
const loadingRuns = ref(false)
const loadingCandidates = ref(false)
const submitting = ref(false)
const selected = ref<string[]>([])
const retrying = ref('')
const runs = shallowRef<ComparisonRun[]>([])
const candidates = shallowRef<Candidate[]>([])
const runError = ref('')
const candidateError = ref('')
const submitError = ref('')
const lifetime = new AbortController()
let candidateRequest: AbortController | undefined
let timer: ReturnType<typeof setTimeout> | undefined
let runRequest: Promise<void> | undefined
let intent: { targets: string; key: string } | undefined
const retryKeys = new Map<string, string>()
const groupedRuns = computed(() => {
  const batches = new Map<string, ComparisonRun[]>()
  for (const run of runs.value) {
    const key = run.batchId ?? run.id
    const group = batches.get(key)
    if (group) group.push(run)
    else batches.set(key, [run])
  }
  return [...batches.entries()].map(([id, items]) => ({
    id,
    runs: items[0]?.batchId ? rankComparisonRuns(items) : items,
    batch: items[0]?.batchId ? {
      total: items[0].batchSize ?? items.length,
      visible: items.length,
      ranked: items.filter(hasComparableResult).length,
      pending: items.filter((item) => item.status === 'queued' || item.status === 'running').length,
      unavailable: items.filter((item) => !hasComparableResult(item) &&
        item.status !== 'queued' && item.status !== 'running').length,
    } : undefined,
  }))
})

onScopeDispose(() => {
  lifetime.abort()
  candidateRequest?.abort()
  clearTimeout(timer)
})

function refreshRuns(): Promise<void> {
  if (lifetime.signal.aborted) return Promise.resolve()
  if (runRequest) return runRequest
  clearTimeout(timer)
  loadingRuns.value = true
  runError.value = ''
  runRequest = requestLiveJSON<{ items: ComparisonRun[] }>(
    comparisonsPath, { signal: lifetime.signal },
  ).then((response) => {
    runs.value = response.items
  }).catch(() => {
    if (!lifetime.signal.aborted) runError.value = '获取比对记录失败，请刷新重试。'
  }).finally(() => {
    runRequest = undefined
    loadingRuns.value = false
    if (panelOpen.value && !lifetime.signal.aborted && !runError.value &&
      runs.value.some((run) => run.status === 'queued' || run.status === 'running')) {
      timer = setTimeout(() => void refreshRuns(), 2500)
    }
  })
  return runRequest
}

async function searchCandidates(query: string): Promise<void> {
  candidateRequest?.abort()
  const controller = new AbortController()
  candidateRequest = controller
  loadingCandidates.value = true
  candidateError.value = ''
  try {
    const response = await requestLiveJSON<{ items: Candidate[] }>(
      `${taskPath}/comparison-candidates?${new URLSearchParams({ q: query })}`,
      { signal: controller.signal },
    )
    if (!controller.signal.aborted) candidates.value = response.items
  } catch {
    if (!controller.signal.aborted) candidateError.value = '加载候选任务失败，请重新搜索。'
  } finally {
    if (candidateRequest === controller) loadingCandidates.value = false
  }
}

function toggle(event: Event): void {
  panelOpen.value = (event.currentTarget as HTMLDetailsElement).open
  if (!panelOpen.value) {
    clearTimeout(timer)
    return
  }
  void refreshRuns()
  if (props.canSubmit) void searchCandidates('')
}

async function startComparison(): Promise<void> {
  if (!selected.value.length || submitting.value) return
  submitting.value = true
  submitError.value = ''
  try {
    const targets = selected.value.join(',')
    if (intent?.targets !== targets) {
      intent = { targets, key: createIdempotencyKey() }
    }
    const response = await requestLiveJSON<{ id: string } | { items: { id: string }[] }>(comparisonsPath, {
      method: 'POST',
      headers: { 'Idempotency-Key': intent.key },
      body: JSON.stringify(selected.value.length === 1
        ? { targetTaskId: selected.value[0] }
        : { targetTaskIds: selected.value }),
      signal: lifetime.signal,
    })
    const ids = 'id' in response ? [response.id] : response.items.map((item) => item.id)
    intent = undefined
    selected.value = []
    await refreshRuns()
    if (!runError.value && !ids.every((id) => runs.value.some((run) => run.id === id))) await refreshRuns()
  } catch (error) {
    if (!lifetime.signal.aborted) {
      submitError.value = error instanceof Error ? error.message : '提交比对失败，请重试。'
    }
  } finally {
    submitting.value = false
  }
}

async function retryComparison(run: ComparisonRun): Promise<void> {
  if (retrying.value) return
  retrying.value = run.id
  submitError.value = ''
  const key = retryKeys.get(run.id) ?? createIdempotencyKey()
  retryKeys.set(run.id, key)
  try {
    await requestLiveJSON(comparisonsPath, {
      method: 'POST',
      headers: { 'Idempotency-Key': key },
      body: JSON.stringify({ targetTaskId: run.targetTaskId }),
      signal: lifetime.signal,
    })
    retryKeys.delete(run.id)
    await refreshRuns()
  } catch (error) {
    if (!lifetime.signal.aborted) {
      submitError.value = error instanceof Error ? error.message : '目标任务重试失败。'
    }
  } finally {
    retrying.value = ''
  }
}

const statuses: Record<string, string> = {
  queued: '排队中', running: '比对中', complete: '已完成', failed: '失败',
  cancelled: '已取消', partial: '部分完成', unsupported: '不可比对',
}
const percent = new Intl.NumberFormat('zh-CN', { style: 'percent', maximumFractionDigits: 2 })
</script>

<template>
  <details class="surface-panel comparison-panel" @toggle="toggle">
    <summary>二进制比对</summary>
    <div v-if="panelOpen" class="comparison-panel__body">
      <p>以当前样本为基准，按完全一致的字节分块计算与目标样本的覆盖率。</p>
      <form v-if="canSubmit" class="comparison-panel__toolbar" @submit.prevent="startComparison">
        <el-select
          v-model="selected"
          aria-label="目标任务"
          placeholder="搜索并选择目标任务（最多 20 个）"
          multiple
          collapse-tags
          :multiple-limit="20"
          filterable
          remote
          clearable
          :disabled="submitting"
          :loading="loadingCandidates"
          :remote-method="searchCandidates"
          no-data-text="暂无符合条件的任务"
        >
          <el-option
            v-for="candidate in candidates"
            :key="candidate.id"
            :label="candidate.displayName"
            :value="candidate.id"
          >
            {{ candidate.displayName }} · {{ formatBytes(candidate.sizeBytes) }}
          </el-option>
        </el-select>
        <el-button type="primary" native-type="submit" :disabled="!selected.length" :loading="submitting">
          开始比对
        </el-button>
      </form>
      <p v-if="candidateError || submitError" role="alert">{{ submitError || candidateError }}</p>
      <div class="comparison-panel__toolbar">
        <strong>最近的比对</strong>
        <el-button text :loading="loadingRuns" @click="refreshRuns">刷新</el-button>
      </div>
      <p v-if="runError" role="alert">{{ runError }}</p>
      <p v-else-if="!loadingRuns && !runs.length">暂无比对记录。</p>
      <section
        v-for="group in groupedRuns" :key="group.id"
        :aria-label="group.batch ? '批量比对结果' : '单个比对结果'" class="comparison-panel__group"
      >
        <template v-if="group.batch">
          <strong>批量比对 · {{ group.batch.total }} 个目标</strong>
          <p role="status" aria-atomic="true">
            已排名 {{ group.batch.ranked }} 个 · 待完成 {{ group.batch.pending }} 个 · 结果不可用 {{ group.batch.unavailable }} 个
          </p>
          <p v-if="group.batch.visible < group.batch.total">
            当前历史显示 {{ group.batch.visible }} 个目标，以下排名基于显示的结果。
          </p>
          <p>按基准覆盖率降序排列，其次按目标覆盖率，同分时保留提交顺序。</p>
        </template>
        <article v-for="(run, index) in group.runs" :key="run.id" class="comparison-panel__run">
          <div class="comparison-panel__toolbar">
            <span v-if="group.batch && hasComparableResult(run)">第 {{ index + 1 }} 名</span>
            <strong>{{ run.targetName }}</strong>
            <span>{{ statuses[run.status] ?? run.status }} · {{ formatDateTime(run.createdAt) }}</span>
            <el-button
              v-if="canSubmit && ['failed', 'cancelled'].includes(run.status)"
              text
              :disabled="!!retrying && retrying !== run.id"
              :loading="retrying === run.id"
              @click="retryComparison(run)"
            >
              重试目标
            </el-button>
          </div>
          <p v-if="run.errorCode">处理诊断 · {{ run.errorCode }}</p>
          <p v-else-if="run.status === 'complete' && !run.result">覆盖率结果不可用。</p>
          <template v-if="run.result">
            <p v-if="run.result.identical">文件内容完全一致 · 基准覆盖 100% · 目标覆盖 100%</p>
            <p v-else>
              匹配 {{ formatBytes(run.result.matchedBytes) }}
              · 基准覆盖 {{ percent.format(run.result.sourceCoverage) }}
              · 目标覆盖 {{ percent.format(run.result.targetCoverage) }}
            </p>
            <p v-if="run.result.intelHex?.status === 'complete'">
              Intel HEX 地址覆盖 · 同地址匹配 {{ formatBytes(run.result.intelHex.matchedBytes) }}
              · 基准 {{ percent.format(run.result.intelHex.sourceCoverage) }}
              · 目标 {{ percent.format(run.result.intelHex.targetCoverage) }}
            </p>
            <p v-else-if="run.result.intelHex">Intel HEX 地址覆盖不可用 · {{ run.result.intelHex.status }}</p>
            <details v-if="run.result.matches.length">
              <summary>查看匹配位置示例（{{ run.result.matches.length }} 处）</summary>
              <ul>
                <li v-for="match in run.result.matches" :key="match.targetOffset">
                  基准偏移 0x{{ match.sourceOffset.toString(16) }} →
                  目标偏移 0x{{ match.targetOffset.toString(16) }} · {{ formatBytes(match.sizeBytes) }}
                </li>
              </ul>
            </details>
          </template>
        </article>
      </section>
      <CodeComparisonPanel :task-id="taskId" :can-submit="canSubmit" />
    </div>
  </details>
</template>

<style scoped>
.comparison-panel {
  padding: 12px 16px;
}

summary {
  cursor: pointer;
}

.comparison-panel > summary {
  font-weight: 600;
}

.comparison-panel__body,
.comparison-panel__group,
.comparison-panel__run {
  display: grid;
  gap: 8px;
  padding-top: 12px;
}

.comparison-panel__run {
  border-top: 1px solid var(--el-border-color);
  overflow-wrap: anywhere;
}

.comparison-panel__toolbar {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.comparison-panel__toolbar .el-select {
  width: min(100%, 360px);
}

.comparison-panel p {
  margin: 0;
}
</style>
