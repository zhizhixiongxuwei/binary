<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { scaApi, type ComparisonOccurrence, type ImpactComparison, type ScaRun } from '@/api/sca'

const props = defineProps<{
  taskId: string
  scaRunId: string
  inventoryId: string
  environmentId: string
  runs: ScaRun[]
  writable: boolean
  busy: boolean
  evidenceWidth: number
}>()
const emit = defineEmits<{ queued: [] }>()
const selectedId = ref('')
const submitted = ref<ScaRun>()
const result = ref<ImpactComparison>()
const evidence = ref<ComparisonOccurrence>()
const evidenceOpen = ref(false)
const loading = ref(false)
const submitting = ref(false)
const error = ref('')
let loadGeneration = 0

const history = computed(() => props.runs.filter((run) => run.comparison))
const matching = computed(() =>
  history.value.find((run) => run.scaRunId === props.scaRunId && run.environmentVersionId === props.environmentId),
)
const run = computed(() =>
  history.value.find((item) => item.id === selectedId.value)
  ?? (submitted.value?.id === selectedId.value ? submitted.value : undefined)
  ?? matching.value,
)
const complete = computed(() => run.value?.status === 'complete' || run.value?.status === 'partial')
const labels: Record<string, string> = {
  reachable: '可达', not_reachable: '模型范围内不可达', unknown: '未知',
  queued: '已排队', running: '分析中', complete: '完成', partial: '部分完成',
  failed: '失败', cancelled: '已取消', not_run: '无可分析目标',
}
const state = (value: string) => labels[value] ?? value
const engineName = (value: string) => value.startsWith('sootup') ? 'SootUp-CHA' : 'ASM-CHA'
const short = (value: string) => value.slice(0, 8)
const failure = (e: unknown) => e instanceof Error ? e.message : '请求失败，请重试。'

async function submit() {
  if (!props.scaRunId || !props.inventoryId || !props.environmentId || submitting.value) return
  const scope = { scaRunId: props.scaRunId, inventoryId: props.inventoryId, environmentVersionId: props.environmentId }
  submitting.value = true
  error.value = ''
  try {
    const queued = await scaApi.compareImpact(props.taskId, scope.scaRunId, scope.inventoryId, scope.environmentVersionId)
    if (!history.value.some((item) => item.id === queued.id)) {
      submitted.value = { ...scope, ...queued, comparison: true, kind: 'impact_analysis', quality: '', error: '' }
    }
    if (props.scaRunId === scope.scaRunId && props.environmentId === scope.environmentVersionId) {
      selectedId.value = queued.id
    }
    emit('queued')
  } catch (e) {
    error.value = failure(e)
  } finally {
    submitting.value = false
  }
}

async function load(cursor = '') {
  const current = run.value
  const generation = ++loadGeneration
  if (!cursor) {
    result.value = undefined
    evidenceOpen.value = false
  }
  if (!current || !complete.value) {
    loading.value = false
    return
  }
  loading.value = true
  error.value = ''
  try {
    const page = await scaApi.comparison(props.taskId, current.id, cursor)
    if (generation !== loadGeneration) return
    if (page.scaRunId !== current.scaRunId || page.inventoryId !== current.inventoryId
      || page.environmentVersionId !== current.environmentVersionId) throw new Error('对照结果范围与所选运行不一致。')
    const items = cursor ? [...(result.value?.items ?? []), ...page.items] : page.items
    result.value = { ...page, items }
  } catch (e) {
    if (generation === loadGeneration) error.value = failure(e)
  } finally {
    if (generation === loadGeneration) loading.value = false
  }
}

watch([() => props.scaRunId, () => props.environmentId], () => {
  selectedId.value = ''
}, { flush: 'sync' })
watch([() => run.value?.id, () => run.value?.status], () => { void load() }, { immediate: true })
</script>

<template>
  <section class="comparison" aria-label="双引擎可达性对照">
    <div class="comparison-toolbar">
      <h3>双引擎可达性对照</h3>
      <el-button v-if="writable" plain type="primary" :loading="submitting"
        :disabled="busy || !scaRunId || !inventoryId || !environmentId || !!submitted && !history.some(r => r.id === submitted?.id)"
        @click="submit">
        运行 ASM 与 SootUp 对照
      </el-button>
    </div>
    <p>使用相同的扫描命中和目标环境。对照结果供评估，漏洞处置由常规分析管理。</p>
    <div v-if="history.length || submitted" class="comparison-toolbar">
      <el-select v-model="selectedId" aria-label="对照运行" placeholder="当前扫描和环境的最新对照">
        <el-option label="当前扫描和环境的最新对照" value="" />
        <el-option v-for="option in history" :key="option.id" :value="option.id"
          :label="`${short(option.id)} · 扫描 ${short(option.scaRunId)} · 环境 ${short(option.environmentVersionId)} · ${state(option.status)}`" />
        <el-option v-if="submitted && !history.some(r => r.id === submitted?.id)"
          :label="`${short(submitted.id)} · 已排队`" :value="submitted.id" />
      </el-select>
      <span v-if="run" role="status">{{ state(run.status) }}</span>
    </div>
    <el-alert v-if="error || run?.error" :title="error || run?.error" type="error" :closable="false" show-icon />
    <el-button v-if="error && complete" link type="primary" @click="load()">重试读取</el-button>
    <div v-if="result" v-loading="loading">
      <p>{{ result.total }} 个漏洞实例，{{ result.differences }} 个状态不同。</p>
      <el-table :data="result.engines" size="small">
        <el-table-column label="引擎" min-width="170">
          <template #default="{ row }">{{ engineName(row.version) }} · {{ state(row.status) }}</template>
        </el-table-column>
        <el-table-column label="可达" min-width="65" prop="counts.reachable" />
        <el-table-column label="模型内不可达" min-width="110" prop="counts.not_reachable" />
        <el-table-column label="未知" min-width="65" prop="counts.unknown" />
        <el-table-column label="耗时 / 采样峰值内存" min-width="174">
          <template #default="{ row }">
            {{ row.status === 'not_run' ? '—' : `${row.durationMs} ms` }} /
            {{ row.peakRssBytes === undefined ? '—' : `${(row.peakRssBytes / 1048576).toFixed(1)} MiB` }}
          </template>
        </el-table-column>
      </el-table>
      <details>
        <summary>对照运行范围与诊断</summary>
        <p>对照运行 <code>{{ run?.id }}</code></p>
        <p>扫描运行 <code>{{ result.scaRunId }}</code></p>
        <p>环境版本 <code>{{ result.environmentVersionId }}</code></p>
        <p>规则摘要 <code>{{ result.knowledgeDigest }}</code></p>
        <div v-for="engine in result.engines" :key="engine.version">
          <strong>{{ engine.version }}</strong>
          <ul v-if="engine.diagnostics.length">
            <li v-for="note in engine.diagnostics" :key="note"><code>{{ note }}</code></li>
          </ul>
        </div>
      </details>
      <el-table :data="result.items" row-key="occurrenceId" empty-text="本次扫描没有漏洞命中。">
        <el-table-column label="漏洞 / 组件" min-width="190">
          <template #default="{ row }">{{ row.vulnerabilityId }}<br>{{ row.componentName }} {{ row.componentVersion }}</template>
        </el-table-column>
        <el-table-column label="ASM" min-width="130">
          <template #default="{ row }">{{ state(row.asm.state) }}</template>
        </el-table-column>
        <el-table-column label="SootUp" min-width="130">
          <template #default="{ row }">{{ state(row.sootUp.state) }}</template>
        </el-table-column>
        <el-table-column label="证据" width="100">
          <template #default="{ row }">
            <el-button type="primary" link @click="evidence = row; evidenceOpen = true">查看证据</el-button>
          </template>
        </el-table-column>
      </el-table>
      <el-button v-if="result.nextCursor" :loading="loading" @click="load(result.nextCursor)">加载更多对照实例</el-button>
    </div>
    <p v-else-if="loading" role="status">正在读取对照结果。</p>
    <el-drawer v-model="evidenceOpen" append-to-body title="双引擎调用证据" :size="evidenceWidth">
      <template v-if="evidence && result">
        <h3>{{ evidence.vulnerabilityId }} · {{ evidence.componentName }} {{ evidence.componentVersion }}</h3>
        <p>归档实例 <code>{{ evidence.componentPath || '未识别' }}</code></p>
        <p v-if="evidence.methods.length">已配置的方法目标</p>
        <ul v-if="evidence.methods.length">
          <li v-for="method in evidence.methods" :key="method.owner + method.name + method.descriptor">
            <code>{{ method.owner }}#{{ method.name }}{{ method.descriptor }}</code>
          </li>
        </ul>
        <section v-for="engine in [evidence.asm, evidence.sootUp]" :key="engine.engineVersion">
          <h4>{{ engineName(engine.engineVersion) }} · {{ state(engine.state) }}</h4>
          <p v-if="engine.matchedTarget">命中目标 <code>{{ engine.matchedTarget }}</code></p>
          <ol v-if="engine.path.length">
            <li v-for="(step, index) in engine.path" :key="index"><code>{{ step }}</code></li>
          </ol>
          <ul v-if="engine.diagnostics.length">
            <li v-for="note in engine.diagnostics" :key="note"><code>{{ note }}</code></li>
          </ul>
        </section>
      </template>
    </el-drawer>
  </section>
</template>

<style scoped>
.comparison { border: 1px solid var(--el-border-color-light); border-radius: 10px; padding: 16px; }
.comparison-toolbar { display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 12px; }
.comparison-toolbar h3 { margin: 0; }
.comparison-toolbar :deep(.el-select) { width: min(100%, 450px); }
.comparison p { margin: 8px 0; }
.comparison details, .comparison .el-table { margin-block: 10px; }
.comparison summary { cursor: pointer; }
code { overflow-wrap: anywhere; }
</style>
