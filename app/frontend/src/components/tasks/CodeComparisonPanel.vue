<script setup lang="ts">
import { onScopeDispose, ref, shallowRef } from 'vue'
import { ApiError } from '@/api/client'
import { requestLiveJSON } from '@/api/live/client'
import CodeComparisonInput, { type CodeComparisonInputValue } from '@/components/tasks/CodeComparisonInput.vue'
import { formatDateTime } from '@/utils/formatters'

type Metrics = {
  tool: string
  architecture?: string
  functionCount: number
  instructionCount: number
}

type CodeMatch = {
  sourceName: string
  sourceEntry?: string
  targetName: string
  targetEntry?: string
  sourceCoverage: number
  targetCoverage: number
}

type CodeRecord = {
  id: string
  createdAt: string
  result: {
    source: Metrics
    target: Metrics
    matchedWindows: number
    sourceCoverage: number
    targetCoverage: number
    limited: boolean
    matches: CodeMatch[]
  }
}

const props = defineProps<{ taskId: string; canSubmit: boolean }>()
const taskPath = '/tasks/' + encodeURIComponent(props.taskId)
const comparisonPath = taskPath + '/code-comparisons'
const projectPath = taskPath + '/code-comparison-projects'
const source = ref<CodeComparisonInputValue>({
  format: 'text', tool: 'ida', architecture: '', content: '', projectId: '', entry: '',
})
const target = ref<CodeComparisonInputValue>({
  format: 'text', tool: 'ghidra', architecture: '', content: '', projectId: '', entry: '',
})
const records = shallowRef<CodeRecord[]>([])
const loading = ref(false)
const submitting = ref(false)
const historyError = ref('')
const submitError = ref('')
const lifetime = new AbortController()
const percent = new Intl.NumberFormat('zh-CN', { style: 'percent', maximumFractionDigits: 2 })
onScopeDispose(() => lifetime.abort())

function hasInput(input: CodeComparisonInputValue): boolean {
  return input.format === 'project' ? Boolean(input.projectId) : Boolean(input.content.trim())
}

function requestInput(input: CodeComparisonInputValue) {
  if (input.format === 'project') {
    return { format: input.format, projectId: input.projectId, entry: input.entry }
  }
  return {
    format: input.format, tool: input.tool, content: input.content,
    ...(input.format === 'text' ? { architecture: input.architecture.trim() } : {}),
  }
}

async function refresh(): Promise<void> {
  if (loading.value) return
  loading.value = true
  historyError.value = ''
  try {
    const data = await requestLiveJSON<{ items: CodeRecord[] }>(comparisonPath, { signal: lifetime.signal })
    records.value = data.items
  } catch {
    if (!lifetime.signal.aborted) historyError.value = '无法读取代码比对记录。'
  } finally {
    loading.value = false
  }
}

async function submit(): Promise<void> {
  if (submitting.value || !hasInput(source.value) || !hasInput(target.value)) return
  submitting.value = true
  submitError.value = ''
  try {
    const result = await requestLiveJSON<CodeRecord>(comparisonPath, {
      method: 'POST',
      body: JSON.stringify({ source: requestInput(source.value), target: requestInput(target.value) }),
      signal: lifetime.signal,
    })
    records.value = [result, ...records.value.filter((item) => item.id !== result.id)].slice(0, 30)
  } catch (error) {
    if (lifetime.signal.aborted) return
    const code = error instanceof ApiError ? error.code : ''
    if (code === 'comparison_incompatible_architecture') {
      submitError.value = '两侧声明的指令架构不同，无法计算指令序列覆盖率。'
    } else if (code === 'comparison_project_unavailable') {
      submitError.value = '所选 Ghidra 项目未发布可用的函数特征，请重新选择。'
    } else if (code === 'invalid_comparison_code_input') {
      submitError.value = '检查输入格式。每侧至少需要三条可识别指令，片段文件上限为 2 MiB。'
    } else {
      submitError.value = '代码比对未完成，请重试。'
    }
  } finally {
    submitting.value = false
  }
}

function handleOpen(event: Event): void {
  if ((event.currentTarget as HTMLDetailsElement).open) void refresh()
}

function metricLabel(input: Metrics): string {
  const tool = input.tool === 'ida' ? 'IDA' : 'Ghidra'
  return [tool, input.architecture, input.functionCount + ' 个可比对函数或片段', input.instructionCount + ' 条指令']
    .filter(Boolean).join(' · ')
}
</script>

<template>
  <details class="code-comparison" @toggle="handleOpen">
    <summary>IDA 与 Ghidra 代码比对</summary>
    <div class="code-comparison__body">
      <form v-if="canSubmit" class="code-comparison__body" @submit.prevent="submit">
        <div class="code-comparison__inputs">
          <CodeComparisonInput v-model="source" label="基准" :project-path="projectPath" :disabled="submitting" />
          <CodeComparisonInput v-model="target" label="目标" :project-path="projectPath" :disabled="submitting" />
        </div>
        <el-button
          class="code-comparison__start" type="primary" native-type="submit"
          :disabled="!hasInput(source) || !hasInput(target)" :loading="submitting"
        >
          比对指令序列
        </el-button>
      </form>
      <p v-if="submitError || historyError" role="alert">{{ submitError || historyError }}</p>
      <div class="code-comparison__header">
        <strong>最近的代码比对</strong>
        <el-button text :loading="loading" @click="refresh">刷新</el-button>
      </div>
      <p v-if="!loading && !records.length">暂无代码比对记录。</p>
      <article v-for="record in records" :key="record.id" class="code-comparison__result">
        <div class="code-comparison__header">
          <strong>{{ record.result.matchedWindows }} 个匹配的指令窗口</strong>
          <span>{{ formatDateTime(record.createdAt) }}</span>
        </div>
        <p>基准覆盖 {{ percent.format(record.result.sourceCoverage) }} · {{ metricLabel(record.result.source) }}</p>
        <p>目标覆盖 {{ percent.format(record.result.targetCoverage) }} · {{ metricLabel(record.result.target) }}</p>
        <p v-if="record.result.limited">输入片段较短、架构未声明或输入特征不完整。</p>
        <details v-if="record.result.matches.length">
          <summary>查看函数与片段证据（{{ record.result.matches.length }} 处）</summary>
          <ul>
            <li v-for="(match, index) in record.result.matches" :key="index">
              {{ match.sourceName }} {{ match.sourceEntry }} → {{ match.targetName }} {{ match.targetEntry }}
              · 基准 {{ percent.format(match.sourceCoverage) }} · 目标 {{ percent.format(match.targetCoverage) }}
            </li>
          </ul>
        </details>
      </article>
    </div>
  </details>
</template>

<style scoped>
.code-comparison {
  border-top: 1px solid var(--el-border-color);
  padding-top: 12px;
}

.code-comparison > summary {
  cursor: pointer;
  font-weight: 600;
}

.code-comparison__body,
.code-comparison__result {
  display: grid;
  gap: 8px;
  padding-top: 12px;
}

.code-comparison__inputs {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 250px), 1fr));
  gap: 12px;
}

.code-comparison__start {
  justify-self: start;
}

.code-comparison__header {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.code-comparison__result {
  border-top: 1px solid var(--el-border-color);
  overflow-wrap: anywhere;
}

.code-comparison p {
  margin: 0;
}
</style>
