<script setup lang="ts">
import { ArrowDown, ChevronRight, ListTree, ShieldCheck } from 'lucide-vue-next'
import { computed, nextTick, onMounted, onScopeDispose, ref, watch } from 'vue'
import {
  scaApi,
  type Inventory,
  type ScaRun,
  type ImpactRunSummary,
  type ReachabilityState,
  type Occurrence,
  type EnvironmentVersion,
  type ComponentInstance,
  type EnvironmentConfig,
  type Fact,
} from '@/api/sca'
import type { TaskResultState } from '@/components/tasks/taskResultTypes'
import ScaComparison from './ScaComparison.vue'
import { formatDateTime } from '@/utils/formatters'

const props = defineProps<{
  taskId: string
  mode?: string
  inputType?: string
  userRole: string | null
}>()
const emit = defineEmits<{ stateChange: [state: TaskResultState]; runQueued: [] }>()
const isSbom = computed(() => props.mode === 'sbom')
const writable = computed(
  () => props.userRole === 'operator' || props.userRole === 'administrator',
)
const inventories = ref<Inventory[]>([]),
  runs = ref<ScaRun[]>([]),
  items = ref<Occurrence[]>([]),
  environments = ref<EnvironmentVersion[]>([]),
  components = ref<ComponentInstance[]>([])
const summary = ref({
    total: 0,
    open: 0,
    ignored: 0,
    unknown: 0,
    uniqueVulnerabilities: 0,
  }),
  loading = ref(false),
  working = ref(false),
  error = ref(''),
  status = ref(''),
  severity = ref(''),
  reachability = ref(''),
  source = ref(''),
  environmentFilter = ref(''),
  attackFilter = ref('')
const environmentId = ref(''),
  cursor = ref(''),
  hasMore = ref(false),
  componentOffset = ref(0),
  moreComponents = ref(false),
  selected = ref<Occurrence | null>(null),
  history = ref<unknown[]>([]),
  drawer = ref(false),
  active = ref(isSbom.value ? 'components' : 'vulnerabilities')
const componentInventoryId = ref('')
const loadingComponents = ref(false)
const pagingOccurrences = ref(false)
const extendedOccurrences = ref(false)
const evidenceWidth = ref(800)
const componentDrawer = ref(false)
const selectedComponent = ref<ComponentInstance>()
const occurrenceResults = ref<HTMLElement | null>(null)
const submittedImpact = ref<ScaRun | null>(null)
const submittingImpact = ref(false)
const impactSummary = ref<ImpactRunSummary | null>(null)
const summaryError = ref('')

function resizeEvidenceDrawer() {
  // Element Plus's drawer splitter accepts pixels and percentages.
  evidenceWidth.value = Math.min(800, Math.floor(window.innerWidth * 0.95))
}
const selectedEnvironment = computed(() =>
  environments.value.find((e) => e.id === environmentId.value),
)
const inventory = computed(() => inventories.value[0])
const componentFields = computed(() => {
  const component = selectedComponent.value
  if (!component) return []
  return [
    { label: '版本', value: component.version || '未声明' },
    { label: '组件组', value: component.group },
    { label: '供应方', value: component.supplier },
    { label: '识别状态', value: label(component.quality) },
    { label: '清单标识', value: component.sourceRef },
    { label: '包标识（PURL）', value: component.purl },
    { label: 'CPE', value: component.cpe },
    { label: '组件路径', value: component.path },
    { label: 'SHA-256', value: component.sha256 },
  ].filter((field) => field.value)
})
const scaRun = computed(() =>
  runs.value.find(
    (r) => r.kind === 'sca_scan' && ['complete', 'partial'].includes(r.status),
  ),
)
const scanInventory = computed(
  () =>
    scaRun.value?.inventoryId ||
    inventories.value.find((i) => i.runId === scaRun.value?.id)?.id,
)
const running = computed(() =>
  Boolean(submittedImpact.value) || runs.value.some((r) => ['queued', 'running'].includes(r.status)),
)
const impactRun = computed(() => {
  if (isSbom.value || !environmentId.value || !scaRun.value) return undefined
  return [submittedImpact.value, ...runs.value].find((run) =>
    run?.kind === 'impact_analysis' && !run.comparison && run.environmentVersionId === environmentId.value
      && run.scaRunId === scaRun.value?.id,
  ) ?? undefined
})
const impactComplete = computed(() => ['complete', 'partial'].includes(impactRun.value?.status ?? ''))
const reachabilityStates: readonly ReachabilityState[] = ['reachable', 'not_reachable', 'unknown', 'not_analyzed']
const assessedCount = computed(() => impactSummary.value
  ? reachabilityStates.reduce((sum, state) => sum + impactSummary.value!.counts[state], 0)
  : 0)
const impactDuration = computed(() => {
  const ms = impactSummary.value?.durationMs
  if (ms === undefined) return ''
  if (ms === 0) return '小于 1 毫秒'
  if (ms < 1000) return `${ms} 毫秒`
  return `${(ms / 1000).toFixed(2)} 秒`
})
const impactStatus = computed(() => {
  if (submittingImpact.value) return '正在提交'
  switch (impactRun.value?.status) {
    case 'queued': return '已排队，等待分析'
    case 'running': return '正在评估漏洞证据'
    case 'complete':
    case 'partial': return '分析完成'
    case 'failed': return '分析失败'
    case 'cancelled': return '分析已取消'
    default: return '当前目标环境尚无分析记录'
  }
})
const documentFormat = computed(() => {
  const document = inventory.value?.document
  if (!document) return ''
  if (!isSbom.value) return props.inputType === 'war' ? 'WAR 归档' : 'JAR 归档'
  const version = document.specVersion.replace(/^SPDX-/, '')
  const encoding = document.encoding === 'tag-value' ? 'Tag/Value' : document.encoding.toUpperCase()
  return [document.standard, version, encoding].filter(Boolean).join(' · ')
})
function currentAssessment(row: Occurrence) {
  const scope = row.dispositions.find(
    (d) => d.environmentVersionId === environmentId.value,
  )
  if (scope && scope.validity !== 'valid') return undefined
  return row.assessments.find(
    (a) =>
      a.environmentVersionId === environmentId.value &&
      Date.parse(a.validUntil) > Date.now(),
  )
}
const latest = computed(() =>
  selected.value ? currentAssessment(selected.value) : undefined,
)
const selectedScope = computed(() =>
  selected.value?.dispositions.find(
    (d) => d.profileId === selectedEnvironment.value?.profileId,
  ),
)
const mode = ref<'suggest' | 'automatic'>('suggest'),
  validHours = ref(24),
  dimensions = ref(isSbom.value ? ['environment', 'attack'] : ['reachability', 'environment', 'attack'])
const envDialog = ref(false),
  editing = ref<EnvironmentVersion | undefined>(),
  envName = ref(''),
  jdk = ref(17),
  application = ref<'java' | 'spring' | 'war'>(
    props.inputType === 'war' ? 'war' : 'java',
  ),
  entries = ref(''),
  external = ref('')
const facts = ref<
  {
    key: string
    value: string
    verified: boolean
    evidence: string
    expiresAt?: string
  }[]
>([])
const dispositionDialog = ref(false),
  newStatus = ref<'open' | 'ignored'>('open'),
  reason = ref(''),
  holdHours = ref(24),
  linkTask = ref(''),
  linkResult = ref(''),
  capability = ref('')
const collectionTasks = ref(''),
  identityMappings = ref('{}')
let alive = true,
  refreshing = false,
  refreshPending = false,
  componentLoadVersion = 0,
  timer: ReturnType<typeof setInterval> | undefined
const labels: Record<string, string> = {
  reachable: '可达',
  not_reachable: '模型范围内不可达',
  unknown: '未知',
  not_analyzed: '未分析',
  applicable: '适用',
  not_applicable: '不适用',
  satisfied: '条件满足',
  not_satisfied: '条件不满足',
  open: '待处置',
  ignored: '已忽略',
  manual: '人工',
  policy: '自动策略',
  complete: '完成',
  partial: '部分完成',
  queued: '排队',
  running: '运行中',
  failed: '失败',
  valid: '有效',
  stale: '已失效',
  critical: '严重',
  high: '高',
  medium: '中',
  low: '低',
  info: '信息',
  identified: '已识别',
  unresolved: '待确认',
  sbom_parse: '清单校验',
  sca_scan: '组件漏洞扫描',
  impact_analysis: '漏洞影响分析',
}
const label = (value: string | undefined) =>
  value ? (labels[value] ?? value) : '未分析'
const reachabilityNotes: Record<string, string> = {
  reachable: '发现从应用入口到漏洞相关代码的调用路径。',
  not_reachable: '在所选目标环境和已覆盖的入口范围内，未发现到漏洞相关代码的调用路径。',
  unknown: '现有证据不足以判定调用路径。可结合规则和覆盖信息核查。',
  not_analyzed: '所选环境暂无有效的可达性结果。可在上方发起分析。',
}
const reasonLabels: Record<string, string> = {
  NO_REVIEWED_VULNERABILITY_RULE: '该漏洞暂无已审校的影响分析规则。',
  CODE_NOT_REACHABLE_WITHIN_MODEL: '已覆盖的调用图支持模型范围内不可达的结论。',
  REQUIRED_ENVIRONMENT_ABSENT: '已验证证据排除了必要的环境条件。',
  REQUIRED_ATTACK_CONDITION_ABSENT: '已验证证据排除了必要的触发条件。',
  ALL_KNOWN_EXPLOIT_BRANCHES_EXCLUDED: '已验证证据排除了规则覆盖的所有触发分支。',
  NO_RELIABLE_EXCLUSION: '现有证据不足以排除此漏洞的影响。',
}
const inventoryDiagnosticLabels: Record<string, string> = {
  MISSING_SOURCE_REF: '组件缺少清单中的来源标识。',
  MISSING_VERSION: '组件缺少版本，无法精确匹配版本范围。',
  IDENTITY_UNRESOLVED: '组件缺少可核对的生态或包坐标，漏洞匹配覆盖有限。',
  IDENTITY_VERSION_CONFLICT: '组件声明的版本与包标识中的版本冲突。',
  DANGLING_RELATION: '依赖关系引用了清单中没有对应记录的组件。',
  VULNERABILITY_INSTANCE_UNMAPPED: '有漏洞命中无法关联到具体组件实例。',
  AMBIGUOUS_SHADED_IDENTITY: '同一归档发现多个 Maven 坐标，需要核对组件身份。',
  EXTERNAL_CLASSPATH_UNVERIFIED: '归档声明了外部依赖，可在目标环境里补充依赖。',
}
function reachabilityTone(value: string | undefined) {
  if (value === 'reachable') return 'danger'
  if (value === 'not_reachable') return 'success'
  return value === 'unknown' ? 'warning' : 'info'
}
function diagnosticLabel(value: string) {
  if (value.includes('java/lang/reflect/') || value.includes('java/lang/Class#forName')) return '调用涉及反射，运行时目标无法由当前模型确定。'
  if (value.startsWith('UNMODELED_DYNAMIC_CALL')) return '包含当前模型无法解析的动态调用。'
  if (value.startsWith('UNRESOLVED_CALL') || value.startsWith('MISSING_METHOD')) return '存在未解析的方法调用，请核对依赖和目标 Java 版本。'
  if (value.startsWith('BYTECODE_NEWER_THAN_TARGET')) return '部分字节码高于目标 Java 版本。'
  if (value.startsWith('NO_SUPPORTED_APPLICATION_ENTRY') || value.startsWith('ENTRY_NOT_RESOLVED')) return '未解析到受支持的应用入口，请核对入口模型。'
  if (value === 'VULNERABLE_TARGET_NOT_IDENTIFIED') return '未定位到规则覆盖的漏洞相关方法。'
  return '分析覆盖受限，具体原因见原始证据。'
}
const coverageNotes = computed(() => [...new Set(latest.value?.code.diagnostics.map(diagnosticLabel))])
function message(e: unknown) {
  return e instanceof Error ? e.message : '请求失败，请重试。'
}
function query() {
  return Object.fromEntries(
    Object.entries({
      status: status.value,
      severity: severity.value,
      reachability: reachability.value,
      source: source.value,
      environment: environmentFilter.value,
      attack: attackFilter.value,
      environmentProfileId: selectedEnvironment.value?.profileId ?? '',
    }).filter(([, v]) => v),
  )
}
async function refresh() {
  if (refreshing) {
    refreshPending = true
    return
  }
  refreshing = true
  loading.value = items.value.length === 0 && inventories.value.length === 0
  try {
    const [o, v, e] = await Promise.all([
      scaApi.overview(props.taskId),
      scaApi.occurrences(props.taskId, query()),
      scaApi.environments(),
    ])
    if (!alive) return
    inventories.value = o.inventories
    runs.value = o.runs
    if (submittedImpact.value && o.runs.some((run) => run.id === submittedImpact.value?.id)) {
      submittedImpact.value = null
    }
    items.value = v.items
    extendedOccurrences.value = false
    summary.value = v.summary
    cursor.value = v.nextCursor
    hasMore.value = v.hasMore
    const oldProfile = selectedEnvironment.value?.profileId
    environments.value = e
    if (!environmentId.value && e[0]) {
      const scope = v.items.flatMap((item) => item.dispositions)[0]
      environmentId.value =
        e.find((env) => env.profileId === scope?.profileId)?.id ?? e[0].id
    }
    if (environmentId.value && !e.some((x) => x.id === environmentId.value)) {
      environmentId.value =
        e.find((x) => x.profileId === oldProfile)?.id ?? e[0]?.id ?? ''
    }
    error.value = ''
    emit('stateChange', { status: 'ready' })
    if (drawer.value && selected.value) {
      const id = selected.value.id
      const detail = await scaApi.detail(props.taskId, id)
      if (alive && selected.value?.id === id) selected.value = detail
    }
  } catch (e) {
    error.value = message(e)
    emit('stateChange', {
      status: 'error',
      title: '组件分析读取失败',
      description: error.value,
    })
  } finally {
    loading.value = false
    refreshing = false
    if (refreshPending && alive) {
      refreshPending = false
      void refresh()
    }
  }
}
function openComponent(row: ComponentInstance) {
  selectedComponent.value = row
  componentDrawer.value = true
}
async function more() {
  if (pagingOccurrences.value || !hasMore.value) return
  const previousItems = items.value
  pagingOccurrences.value = true
  try {
    const p = await scaApi.occurrences(props.taskId, {
      ...query(),
      cursor: cursor.value,
    })
    if (!alive || items.value !== previousItems) return
    items.value.push(...p.items)
    extendedOccurrences.value = true
    cursor.value = p.nextCursor
    hasMore.value = p.hasMore
  } catch (e) {
    error.value = message(e)
  } finally {
    pagingOccurrences.value = false
  }
}
async function act(fn: () => Promise<unknown>) {
  if (working.value) return
  working.value = true
  try {
    await fn()
    await refresh()
  } catch (e) {
    error.value = message(e)
  } finally {
    working.value = false
  }
}
async function loadComponents(reset = true) {
  const id = inventory.value?.id
  if (!id || (!reset && loadingComponents.value)) return
  const version = ++componentLoadVersion
  loadingComponents.value = true
  if (reset) {
    components.value = []
    moreComponents.value = false
    componentInventoryId.value = ''
  }
  try {
    const p = await scaApi.components(
      props.taskId,
      id,
      reset ? 0 : componentOffset.value,
    )
    if (!alive || inventory.value?.id !== id || version !== componentLoadVersion) return
    components.value = reset ? p.items : [...components.value, ...p.items]
    componentInventoryId.value = id
    componentOffset.value = p.nextOffset
    moreComponents.value = p.hasMore
  } catch (e) {
    if (alive && version === componentLoadVersion) error.value = message(e)
  } finally {
    if (version === componentLoadVersion) loadingComponents.value = false
  }
}
async function select(row: Occurrence) {
  selected.value = row
  history.value = []
  drawer.value = true
  try {
    const [detail, events] = await Promise.all([
      scaApi.detail(props.taskId, row.id),
      scaApi.history(props.taskId, row.id),
    ])
    if (!alive || !drawer.value || selected.value?.id !== row.id) return
    selected.value = detail
    history.value = events
  } catch (e) {
    error.value = message(e)
  }
}
function editEnvironment(existing?: EnvironmentVersion) {
  editing.value = existing
  const c = existing?.config
  envName.value = c?.name ?? ''
  jdk.value = c?.javaRelease ?? 17
  application.value =
    c?.applicationType ?? (props.inputType === 'war' ? 'war' : 'java')
  entries.value = c?.entryPoints.join('\n') ?? ''
  external.value = c?.externalDependencies.join('\n') ?? ''
  facts.value = c
    ? Object.entries(c.facts).map(([key, v]) => ({
        key,
        value: v.value,
        verified: v.verified,
        evidence: v.evidence,
        ...(v.expiresAt ? { expiresAt: v.expiresAt } : {}),
      }))
    : []
  envDialog.value = true
}
async function saveEnvironment() {
  const values: Record<string, Fact> = {}
  for (const f of facts.value) {
    if (!f.key.trim()) continue
    if (values[f.key]) {
      error.value = '环境条件名称不能重复'
      return
    }
    values[f.key] = {
      value: f.value,
      verified: f.verified,
      evidence: f.evidence,
      ...(f.expiresAt ? { expiresAt: f.expiresAt } : {}),
    }
  }
  const config: EnvironmentConfig = {
    name: envName.value.trim(),
    javaRelease: jdk.value,
    applicationType: application.value,
    entryPoints: entries.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean),
    externalDependencies: external.value
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean),
    facts: values,
  }
  await act(async () => {
    const v = await scaApi.saveEnvironment(config, editing.value)
    environmentId.value = v.id
    envDialog.value = false
  })
}
async function analyze() {
  const run = scaRun.value
  const inventoryId = scanInventory.value
  const environment = environmentId.value
  if (!run || !inventoryId || !environment || working.value) return
  await act(async () => {
    submittingImpact.value = true
    try {
      const queued = await scaApi.analyze(props.taskId, run.id, inventoryId, environment, {
        mode: mode.value,
        validHours: validHours.value,
        reachability: dimensions.value.includes('reachability'),
        environment: dimensions.value.includes('environment'),
        attack: dimensions.value.includes('attack'),
      })
      if (!isSbom.value) {
        submittedImpact.value = {
          ...queued,
          kind: 'impact_analysis',
          inventoryId,
          scaRunId: run.id,
          environmentVersionId: environment,
          quality: '',
          error: '',
        }
      }
      emit('runQueued')
    } finally {
      submittingImpact.value = false
    }
  })
}
async function loadImpactSummary() {
  const run = impactRun.value
  impactSummary.value = null
  summaryError.value = ''
  if (!run || !impactComplete.value) return
  try {
    const result = await scaApi.impactSummary(props.taskId, run.id)
    if (alive && impactRun.value?.id === run.id) impactSummary.value = result
  } catch (e) {
    if (alive && impactRun.value?.id === run.id) summaryError.value = message(e)
  }
}
function openReachabilityDetails() {
  status.value = ''
  reachability.value = ''
  severity.value = ''
  source.value = ''
  environmentFilter.value = ''
  attackFilter.value = ''
  void refresh()
  void nextTick(() => {
    occurrenceResults.value?.focus({ preventScroll: true })
    occurrenceResults.value?.scrollIntoView({ block: 'start' })
  })
}
function rescan() {
  return act(async () => {
    await scaApi.scan(props.taskId)
    emit('runQueued')
  })
}
function disposition(next: 'open' | 'ignored') {
  newStatus.value = next
  reason.value = ''
  holdHours.value = 24
  dispositionDialog.value = true
}
async function change() {
  if (!selected.value || !selectedEnvironment.value) return
  const expires = new Date(Date.now() + holdHours.value * 3600000).toISOString()
  await act(async () => {
    await scaApi.change(props.taskId, selected.value!.id, {
      environmentVersionId: environmentId.value,
      status: newStatus.value,
      expectedRevision: selectedScope.value?.revision ?? 0,
      reason: reason.value,
      expiresAt: newStatus.value === 'ignored' ? expires : null,
      overrideUntil: newStatus.value === 'open' ? expires : null,
    })
    dispositionDialog.value = false
    history.value = await scaApi.history(props.taskId, selected.value!.id)
  })
}
async function link() {
  await act(async () => {
    linkResult.value = JSON.stringify(
      await scaApi.link(props.taskId, linkTask.value),
      null,
      2,
    )
  })
}
async function collectSWID() {
  await act(async () => {
    const mappings: unknown = JSON.parse(identityMappings.value)
    if (
      !mappings ||
      typeof mappings !== 'object' ||
      Array.isArray(mappings) ||
      Object.values(mappings).some((v) => typeof v !== 'string')
    )
      throw new Error('身份映射必须是 tagId 到 PURL 的 JSON 对象')
    await scaApi.swidCollection(
      props.taskId,
      [
        ...new Set([
          props.taskId,
          ...collectionTasks.value
            .split('\n')
            .map((s) => s.trim())
            .filter(Boolean),
        ]),
      ],
      mappings as Record<string, string>,
    )
    emit('runQueued')
  })
}
watch(environmentId, () => {
  void refresh()
})
watch([() => impactRun.value?.id, () => impactRun.value?.status], () => {
  void loadImpactSummary()
})
watch([active, () => inventory.value?.id], ([tab, id]) => {
  if (tab === 'components' && id && componentInventoryId.value !== id) {
    componentDrawer.value = false
    selectedComponent.value = undefined
    void loadComponents()
  }
})
onMounted(() => {
  resizeEvidenceDrawer()
  window.addEventListener('resize', resizeEvidenceDrawer)
  void refresh()
  void scaApi
    .capabilities()
    .then((c) => {
      capability.value = JSON.stringify(c.rules, null, 2)
    })
    .catch((e) => {
      error.value = message(e)
    })
  timer = setInterval(() => {
    if (!working.value && !pagingOccurrences.value && (running.value || !extendedOccurrences.value)) {
      void refresh()
    }
  }, 5000)
})
onScopeDispose(() => {
  alive = false
  window.removeEventListener('resize', resizeEvidenceDrawer)
  if (timer) clearInterval(timer)
})
</script>

<template>
  <section class="sca-workspace" v-loading="loading">
    <header class="sca-toolbar">
      <div>
        <h2>{{ isSbom ? 'SBOM 清单扫描结果' : 'Java 组件漏洞分析结果' }}</h2>
        <p v-if="inventory">
          <strong>{{ documentFormat }}</strong>
          <span v-if="inventory.document.quality === 'partial'"> · 部分识别，详见清单诊断</span>
        </p>
      </div>
      <div class="sca-actions">
        <el-button @click="refresh">刷新</el-button>
        <el-button v-if="writable" :loading="working" :disabled="running" @click="rescan">
          重新扫描
        </el-button>
      </div>
    </header>
    <el-alert v-if="error" :title="error" type="error" show-icon :closable="false" />
    <div class="sca-run" role="status">
      <el-tag v-if="running" type="warning">分析执行中</el-tag>
      <template v-if="runs[0]">
        <span>{{ label(runs[0].kind) }} · {{ label(runs[0].status) }}</span>
        <span v-if="runs[0].quality === 'partial'">（部分覆盖）</span>
        <span v-if="runs[0].error" class="sca-error">{{ runs[0].error }}</span>
      </template>
      <span v-else>扫描尚未生成结果。</span>
    </div>
    <div v-if="inventory" class="sca-metrics">
      <article>
        <span>组件</span><strong>{{ inventory.componentCount }}</strong>
      </article>
      <article v-if="isSbom">
        <span>依赖关系</span><strong>{{ inventory.dependencyCount }}</strong>
      </article>
      <article>
        <span>命中漏洞</span><strong>{{ scaRun ? summary.uniqueVulnerabilities : '—' }}</strong>
        <small v-if="scaRun">{{ summary.total }} 个组件漏洞实例</small>
      </article>
      <article>
        <span>待处置实例</span><strong>{{ scaRun ? summary.open : '—' }}</strong>
      </article>
      <article v-if="!isSbom">
        <span>已忽略实例</span><strong>{{ scaRun ? summary.ignored : '—' }}</strong>
      </article>
    </div>

    <el-tabs v-model="active">
      <el-tab-pane :label="isSbom ? '组件清单' : '包内组件'" name="components">
        <template v-if="inventory">
          <div class="sca-toolbar sca-inventory-heading">
            <div class="sca-section-heading">
              <ListTree :size="19" aria-hidden="true" />
              <h3>{{ isSbom ? '清单组件' : '包内组件' }}</h3>
            </div>
            <el-button v-if="isSbom && scaRun" type="primary" plain :icon="ChevronRight" @click="active = 'vulnerabilities'">
              查看漏洞命中（{{ summary.uniqueVulnerabilities }}）
            </el-button>
          </div>
          <el-table v-loading="loadingComponents" :data="components" empty-text="没有可显示的组件记录。">
            <el-table-column label="组件" min-width="190">
              <template #default="{ row }">
                <strong>{{ row.name || '未命名组件' }}</strong>
                <small v-if="row.group" class="sca-row-detail">{{ row.group }}</small>
              </template>
            </el-table-column>
            <el-table-column label="版本" width="110">
              <template #default="{ row }">{{ row.version || '待确认' }}</template>
            </el-table-column>
            <el-table-column label="识别状态" width="110">
              <template #default="{ row }">
                <el-tag size="small" :type="row.quality === 'identified' ? 'success' : 'warning'">
                  {{ label(row.quality) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column :label="isSbom ? '包标识或清单引用' : '归档内路径'" min-width="250">
              <template #default="{ row }">
                <code>{{ isSbom ? (row.purl || row.sourceRef || '—') : (row.path || '—') }}</code>
                <small v-if="!isSbom && row.purl" class="sca-row-detail">{{ row.purl }}</small>
              </template>
            </el-table-column>
            <el-table-column v-if="isSbom" label="详情" width="105">
              <template #default="{ row }">
                <el-button link type="primary" :aria-label="`查看组件详情：${row.name}`" @click="openComponent(row)">
                  查看详情
                </el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-button v-if="moreComponents" class="sca-more" :loading="loadingComponents" @click="loadComponents(false)">
            加载更多组件
          </el-button>

          <details v-if="inventory.document.diagnostics.length" class="sca-advanced sca-inventory-details">
            <summary>清单诊断（{{ inventory.document.diagnostics.length }}）</summary>
            <ul class="sca-evidence-list">
              <li v-for="(diagnostic, index) in inventory.document.diagnostics.slice(0, 30)" :key="index">
                {{ inventoryDiagnosticLabels[diagnostic.code] || diagnostic.message }}
                <small v-if="diagnostic.ref" class="sca-row-detail">{{ diagnostic.ref }}</small>
              </li>
            </ul>
            <p v-if="inventory.document.diagnostics.length > 30">显示前 30 条诊断。</p>
          </details>
          <details v-if="writable" class="sca-advanced sca-inventory-details">
            <summary>清单对照与 SWID 集合</summary>
            <div class="sca-settings__row">
              <el-input v-model="linkTask" aria-label="关联的 SBOM 任务 ID"
                placeholder="输入关联的 SBOM 任务 ID" style="max-width: 360px" />
              <el-button :disabled="!linkTask" :loading="working" @click="link">关联并核对</el-button>
            </div>
            <pre v-if="linkResult">{{ linkResult }}</pre>
            <template v-if="inventory.document.standard === 'SWID'">
              <h4>构建 SWID 标签集合</h4>
              <p>分别上传标签后，在这里填写其他 SWID 任务 ID，每行一个。</p>
              <el-input v-model="collectionTasks" type="textarea" :rows="3" aria-label="其他 SWID 任务 ID" />
              <p>可选身份映射使用 tagId 到 PURL 的 JSON 对象。</p>
              <el-input v-model="identityMappings" type="textarea" :rows="3" aria-label="SWID 身份映射" />
              <el-button class="sca-more" :loading="working" :disabled="running" @click="collectSWID">
                构建集合并扫描
              </el-button>
            </template>
          </details>
        </template>
        <el-empty v-else :description="running ? '正在生成组件清单。' : '暂无组件清单，请查看执行进度。'" />
      </el-tab-pane>

      <el-tab-pane :label="isSbom ? '漏洞命中' : '漏洞与可达性'" name="vulnerabilities">
        <component v-if="scaRun" :is="isSbom ? 'details' : 'section'" class="sca-settings" aria-label="目标环境与分析">
          <summary v-if="isSbom">按目标环境分析漏洞影响</summary>
          <p v-if="isSbom">当前输入为软件清单。可核对已知的环境和触发条件。方法调用路径需要 Java 字节码。</p>
          <div v-else class="sca-section-heading">
            <ShieldCheck :size="20" aria-hidden="true" />
            <div>
              <h3>可达性分析</h3>
              <p>选择目标 Java 环境，检查从应用入口到漏洞相关代码的调用路径。</p>
            </div>
          </div>
          <div class="sca-settings__row">
            <el-select v-model="environmentId" aria-label="目标环境" placeholder="选择目标环境" style="width: 240px">
              <el-option v-for="e in environments" :key="e.id" :value="e.id"
                :label="e.config.name + ' · Java ' + e.config.javaRelease + ' · v' + e.revision" />
            </el-select>
            <el-button v-if="writable" @click="editEnvironment()">新建环境</el-button>
            <el-button v-if="writable && selectedEnvironment" @click="editEnvironment(selectedEnvironment)">编辑环境</el-button>
            <el-button v-if="writable" type="primary" :loading="working"
              :disabled="!scanInventory || !environmentId || !dimensions.length || running" @click="analyze">
              {{ isSbom ? '开始影响分析' : '开始可达性分析' }}
            </el-button>
          </div>
          <section v-if="!isSbom" class="sca-impact" aria-label="可达性结果" aria-live="polite">
            <div class="sca-toolbar">
              <div>
                <h3>可达性结果</h3>
                <p>
                  <strong>{{ impactStatus }}</strong>
                  <span v-if="impactComplete && impactSummary"> · {{ assessedCount }} 个漏洞实例</span>
                  <span v-if="impactDuration"> · 运行耗时 {{ impactDuration }}</span>
                </p>
              </div>
              <el-button v-if="impactComplete" type="primary" plain :icon="ArrowDown" @click="openReachabilityDetails">
                查看漏洞明细
              </el-button>
            </div>
            <p v-if="impactRun?.status === 'failed' && impactRun.error" class="sca-error">{{ impactRun.error }}</p>
            <template v-if="impactComplete">
              <div v-if="impactSummary" class="sca-impact__counts">
                <div v-for="state in reachabilityStates" :key="state">
                  <el-tag size="small" :type="reachabilityTone(state)">{{ label(state) }}</el-tag>
                  <strong>{{ impactSummary.counts[state] }}</strong>
                </div>
              </div>
              <div v-else-if="summaryError" class="sca-settings__row">
                <p>运行统计暂时无法读取。</p>
                <el-button link type="primary" @click="loadImpactSummary">重试读取</el-button>
              </div>
              <p v-else>正在读取本次统计。</p>
              <details class="sca-advanced">
                <summary>运行记录</summary>
                <p>运行编号 <code>{{ impactRun?.id }}</code></p>
              </details>
            </template>
          </section>
          <details v-if="writable" class="sca-advanced sca-options">
            <summary>分析维度与处置策略</summary>
            <div class="sca-settings__row">
              <el-checkbox-group v-model="dimensions">
                <el-checkbox v-if="!isSbom" value="reachability">漏洞可达性</el-checkbox>
                <el-checkbox value="environment">环境适用性</el-checkbox>
                <el-checkbox value="attack">触发条件</el-checkbox>
              </el-checkbox-group>
              <el-radio-group v-model="mode">
                <el-radio value="suggest">仅分析并建议</el-radio>
                <el-radio value="automatic">满足证据门槛时自动忽略</el-radio>
              </el-radio-group>
              <label>有效期（小时） <el-input-number v-model="validHours" :min="1" :max="2160" /></label>
            </div>
          </details>
        </component>
        <ScaComparison v-if="!isSbom && scaRun"
          :task-id="taskId" :sca-run-id="scaRun.id" :inventory-id="scanInventory || ''"
          :environment-id="environmentId" :runs="runs" :writable="writable" :busy="running" :evidence-width="evidenceWidth"
          @queued="emit('runQueued'); refresh()" />
        <section v-if="scaRun || items.length" ref="occurrenceResults" class="sca-occurrence-results" tabindex="-1" aria-label="漏洞明细">
          <div class="sca-filters" aria-label="筛选漏洞">
            <el-select v-model="status" aria-label="处置状态" placeholder="全部状态" style="width: 130px" @change="refresh">
              <el-option value="" label="全部状态" />
              <el-option value="open" label="待处置" />
              <el-option value="ignored" label="已忽略" />
            </el-select>
            <el-select v-if="!isSbom" v-model="reachability" clearable placeholder="可达性"
              aria-label="可达性" style="width: 165px" @change="refresh">
              <el-option v-for="s in ['reachable', 'not_reachable', 'unknown', 'not_analyzed']" :key="s" :value="s" :label="label(s)" />
            </el-select>
            <el-select v-model="severity" clearable placeholder="严重性" aria-label="严重性"
              style="width: 120px" @change="refresh">
              <el-option v-for="s in ['critical', 'high', 'medium', 'low', 'info']" :key="s" :value="s" :label="label(s)" />
            </el-select>
            <details class="sca-advanced sca-advanced--filters">
              <summary>更多筛选</summary>
              <div class="sca-settings__row">
                <el-select v-model="environmentFilter" clearable placeholder="环境适用性" aria-label="环境适用性"
                  style="width: 140px" @change="refresh">
                  <el-option v-for="s in ['applicable', 'not_applicable', 'unknown']" :key="s" :value="s" :label="label(s)" />
                </el-select>
                <el-select v-model="attackFilter" clearable placeholder="触发条件" aria-label="触发条件"
                  style="width: 130px" @change="refresh">
                  <el-option v-for="s in ['satisfied', 'not_satisfied', 'unknown']" :key="s" :value="s" :label="label(s)" />
                </el-select>
                <el-select v-model="source" clearable placeholder="处置来源" aria-label="处置来源"
                  style="width: 130px" @change="refresh">
                  <el-option value="policy" label="自动策略" />
                  <el-option value="manual" label="人工" />
                </el-select>
              </div>
            </details>
          </div>

          <el-table :data="items" row-key="id" @row-click="select"
            :empty-text="summary.total ? '没有符合筛选条件的漏洞。' : '本次扫描未匹配到已知漏洞。'">
            <el-table-column label="漏洞 / 组件" min-width="235">
              <template #default="{ row }">
                <strong>{{ row.vulnerability.id }}</strong>
                <span class="sca-row-detail">{{ row.vulnerability.component.name }} {{ row.vulnerability.component.version }}</span>
                <small v-if="!isSbom && row.vulnerability.component.path" class="sca-row-detail">{{ row.vulnerability.component.path }}</small>
              </template>
            </el-table-column>
            <el-table-column label="严重性" width="82">
              <template #default="{ row }">{{ label(row.vulnerability.severity) }}</template>
            </el-table-column>
            <el-table-column v-if="isSbom" label="修复版本" min-width="120">
              <template #default="{ row }">{{ row.vulnerability.fixedVersion || '待确认' }}</template>
            </el-table-column>
            <el-table-column v-else label="可达性" min-width="152">
              <template #default="{ row }">
                <el-tag :type="reachabilityTone(currentAssessment(row)?.reachability)">
                  {{ label(currentAssessment(row)?.reachability) }}
                </el-tag>
              </template>
            </el-table-column>
            <el-table-column label="处置状态" width="100">
              <template #default="{ row }">
                <el-tag :type="row.status === 'ignored' ? 'info' : 'warning'">{{ label(row.status) }}</el-tag>
              </template>
            </el-table-column>
            <el-table-column label="证据" width="90">
              <template #default="{ row }">
                <el-button type="primary" link @click.stop="select(row)">查看证据</el-button>
              </template>
            </el-table-column>
          </el-table>
          <el-button v-if="hasMore" class="sca-more" :loading="pagingOccurrences" @click="more">加载更多漏洞</el-button>
        </section>
        <el-empty v-else :description="running ? '正在匹配组件漏洞。' : '暂无漏洞扫描结果，请查看执行进度。'" />
      </el-tab-pane>

      <el-tab-pane label="分析覆盖与规则" name="coverage">
        <p>调用图覆盖所选目标环境和入口。反射、未解析依赖和运行库缺口可能产生未知结论。</p>
        <details class="sca-advanced">
          <summary>查看规则包</summary>
          <pre>{{ capability || '暂无规则包信息。' }}</pre>
        </details>
      </el-tab-pane>
    </el-tabs>

    <el-drawer v-if="isSbom" v-model="componentDrawer" append-to-body title="组件详情" :size="evidenceWidth">
      <template v-if="selectedComponent">
        <h3>{{ selectedComponent.name }}</h3>
        <dl class="sca-evidence-summary">
          <div v-for="field in componentFields" :key="field.label">
            <dt>{{ field.label }}</dt>
            <dd>{{ field.value }}</dd>
          </div>
        </dl>
        <template v-if="selectedComponent.references?.length">
          <h4>外部引用</h4>
          <ul class="sca-evidence-list">
            <li v-for="(reference, index) in selectedComponent.references" :key="index">
              {{ reference.type }} <code>{{ reference.value }}</code>
            </li>
          </ul>
        </template>
      </template>
    </el-drawer>
    <el-drawer v-model="drawer" append-to-body title="漏洞证据与处置" :size="evidenceWidth">
      <template v-if="selected">
        <div class="sca-evidence-heading">
          <h3>{{ selected.vulnerability.id }}</h3>
          <el-tag :type="selected.status === 'ignored' ? 'info' : 'warning'">{{ label(selected.status) }}</el-tag>
        </div>
        <p v-if="selected.vulnerability.title">{{ selected.vulnerability.title }}</p>
        <dl class="sca-evidence-summary">
          <div><dt>受影响组件</dt><dd>{{ selected.vulnerability.component.name }} {{ selected.vulnerability.component.version }}</dd></div>
          <div><dt>严重性</dt><dd>{{ label(selected.vulnerability.severity) }}</dd></div>
          <div><dt>修复版本</dt><dd>{{ selected.vulnerability.fixedVersion || '暂无明确修复版本' }}</dd></div>
          <div v-if="selected.vulnerability.component.path">
            <dt>{{ isSbom ? '组件路径' : '归档内路径' }}</dt><dd><code>{{ selected.vulnerability.component.path }}</code></dd>
          </div>
        </dl>

        <section v-if="!isSbom || latest" class="sca-settings">
          <div class="sca-evidence-heading">
            <h4>{{ isSbom ? '环境与触发条件' : '可达性结论' }}</h4>
            <el-tag v-if="!isSbom" :type="reachabilityTone(latest?.reachability)">{{ label(latest?.reachability) }}</el-tag>
          </div>
          <p v-if="selectedEnvironment">目标环境 {{ selectedEnvironment.config.name }} · Java {{ selectedEnvironment.config.javaRelease }}</p>
          <p v-if="!isSbom">{{ reachabilityNotes[latest?.reachability || 'not_analyzed'] }}</p>
          <template v-if="latest">
            <p v-if="isSbom || latest.reachability !== 'reachable'">{{ reasonLabels[latest.reason] || latest.reason }}</p>
            <div class="sca-evidence-dimensions">
              <span>环境适用性 <strong>{{ label(latest.environment) }}</strong></span>
              <span>触发条件 <strong>{{ label(latest.attack) }}</strong></span>
              <span>有效至 <strong>{{ formatDateTime(latest.validUntil) }}</strong></span>
            </div>
            <template v-if="latest.code.path.length">
              <h4>调用路径</h4>
              <ol class="sca-call-path">
                <li v-for="(step, index) in latest.code.path" :key="index"><code>{{ step }}</code></li>
              </ol>
            </template>
            <template v-if="coverageNotes.length">
              <h4>覆盖缺口</h4>
              <ul class="sca-evidence-list"><li v-for="note in coverageNotes" :key="note">{{ note }}</li></ul>
            </template>
          </template>
        </section>

        <div class="sca-settings__row sca-drawer-actions">
          <el-select v-model="environmentId" aria-label="查看环境" placeholder="查看环境" style="width: 240px">
            <el-option v-for="e in environments" :key="e.id" :value="e.id" :label="e.config.name" />
          </el-select>
          <el-button v-if="writable" :disabled="!selectedEnvironment" @click="disposition('ignored')">人工忽略</el-button>
          <el-button v-if="writable" :disabled="!selectedEnvironment" @click="disposition('open')">恢复待处置</el-button>
        </div>
        <p v-if="selectedScope">
          {{ label(selectedScope.status) }} · {{ label(selectedScope.source) }} · {{ label(selectedScope.validity) }}
          <span v-if="selectedScope.reason"> · {{ reasonLabels[selectedScope.reason] || selectedScope.reason }}</span>
        </p>

        <details class="sca-advanced sca-inventory-details">
          <summary>漏洞说明与原始证据</summary>
          <p>{{ selected.vulnerability.description }}</p>
          <p v-if="selected.vulnerability.component.purl">包标识 <code>{{ selected.vulnerability.component.purl }}</code></p>
          <h4>原始 CVSS 与来源</h4>
          <pre>{{ JSON.stringify({ cvss: selected.vulnerability.cvss, dataSource: selected.vulnerability.dataSource }, null, 2) }}</pre>
          <template v-if="latest">
            <h4>条件证据与覆盖诊断</h4>
            <pre>{{ [...latest.evidence, ...latest.code.diagnostics].join('\n') || '无额外诊断' }}</pre>
            <p v-if="latest.code.engineVersion">字节码引擎 <code>{{ latest.code.engineVersion }}</code></p>
            <p v-if="latest.code.ruleId">匹配规则 <code>{{ latest.code.ruleId }}</code></p>
            <p v-if="latest.code.matchedTarget">命中目标 <code>{{ latest.code.matchedTarget }}</code></p>
            <p v-if="latest.code.inputSha256">输入 SHA‑256 <code>{{ latest.code.inputSha256 }}</code></p>
            <p>规则版本 <code>{{ latest.knowledgeDigest }}</code></p>
          </template>
        </details>
        <details class="sca-advanced sca-inventory-details">
          <summary>分析与处置历史</summary>
          <pre>{{ JSON.stringify({ assessments: selected.assessments, events: history }, null, 2) }}</pre>
        </details>
      </template>
    </el-drawer>
    <el-dialog
      v-model="envDialog"
      :title="editing ? '创建环境新版本' : '新建目标环境'"
      width="min(900px,95vw)"
      ><el-alert
        v-if="error"
        :title="error"
        type="error"
        :closable="false"
      /><el-form label-position="top"
        ><el-form-item label="环境名称"
          ><el-input v-model="envName" maxlength="255" placeholder="例如 Java 8 演示环境"
        /></el-form-item>
        <div class="sca-settings__row">
          <el-form-item label="目标 Java"
            ><el-select v-model="jdk" style="width: 150px"
              ><el-option
                v-for="j in [8, 11, 17, 21]"
                :key="j"
                :value="j"
                :label="`Java ${j}`" /></el-select></el-form-item
          ><el-form-item label="应用入口模型"
            ><el-select v-model="application" style="width: 220px"
              ><el-option
                value="java"
                label="Java / main 与显式入口" /><el-option
                value="spring"
                label="Spring / 保守公共入口" /><el-option
                value="war"
                label="WAR / 保守生命周期入口" /></el-select
          ></el-form-item>
        </div>
        <el-form-item
          label="补充入口（每行一个：包名/类名#方法名(参数描述符)返回描述符）"
          ><el-input
            v-model="entries"
            type="textarea"
            :rows="3" /></el-form-item
        ><el-form-item label="外部依赖任务 ID（已上传的 JAR/WAR，每行一个）"
          ><el-input v-model="external" type="textarea" :rows="2"
        /></el-form-item>
        <p>
          配置事实默认为未验证。只有与对应规则匹配、附有可核查依据且仍有效的事实，才能用于自动排除。
        </p>
        <div v-for="(f, i) in facts" :key="i" class="sca-fact">
          <el-input
            v-model="f.key"
            placeholder="条件名称，如 log4j.contextLookupPattern"
          /><el-input
            v-model="f.value"
            placeholder="值：true / false / 实际值"
          /><el-checkbox v-model="f.verified">有验证证据</el-checkbox
          ><el-input
            v-model="f.evidence"
            type="textarea"
            placeholder="证据来源、范围及确认时间"
          /><el-input
            v-model="f.expiresAt"
            placeholder="证据有效至（可选，如 2026-12-01T00:00:00+08:00）"
          />
          <el-button text type="danger" @click="facts.splice(i, 1)"
            >删除</el-button
          >
        </div>
        <el-button
          @click="
            facts.push({ key: '', value: '', verified: false, evidence: '' })
          "
          >添加环境或攻击条件</el-button
        ></el-form
      ><template #footer
        ><el-button @click="envDialog = false">取消</el-button
          ><el-button type="primary" :loading="working" :disabled="!envName.trim()" @click="saveEnvironment"
            >{{ editing ? '保存新版本' : '保存环境' }}</el-button
        ></template
      ></el-dialog
    >
    <el-dialog
      v-model="dispositionDialog"
      :title="newStatus === 'ignored' ? '人工忽略漏洞' : '恢复待处置'"
      width="500px"
      ><p>
        {{
          newStatus === 'ignored'
            ? '该操作是风险处置，不等于已证明不受影响。'
            : '有效期内保留待处置，自动策略不会立即再次忽略。'
        }}
      </p>
      <el-input
        v-model="reason"
        type="textarea"
        :rows="4"
        maxlength="1024"
        placeholder="请填写处置理由"
      />
      <p>
        有效期（小时）
        <el-input-number v-model="holdHours" :min="1" :max="2160" />
      </p>
      <template #footer
        ><el-button @click="dispositionDialog = false">取消</el-button
        ><el-button
          type="primary"
          :disabled="!reason.trim()"
          :loading="working"
          @click="change"
          >确认{{ newStatus === 'ignored' ? '忽略' : '恢复' }}</el-button
        ></template
      ></el-dialog
    >
  </section>
</template>

<style scoped>
.sca-workspace {
  padding: 18px;
  min-width: 0;
}
.sca-toolbar,
.sca-settings__row,
.sca-actions,
.sca-filters {
  display: flex;
  align-items: center;
  gap: 12px;
  flex-wrap: wrap;
}
.sca-toolbar {
  justify-content: space-between;
}
.sca-toolbar h2 {
  font-size: 19px;
  margin: 0;
}
.sca-toolbar p,
.sca-settings p {
  color: var(--text-muted);
  font-size: 13px;
}
.sca-toolbar p {
  margin: 6px 0 0;
}
.sca-metrics {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
  margin: 12px 0 16px;
}
.sca-metrics article {
  border: 1px solid var(--line);
  background: var(--surface-raised);
  padding: 12px 14px;
  border-radius: 8px;
  display: flex;
  flex-direction: column;
  gap: 3px;
}
.sca-metrics strong {
  font-size: 25px;
  font-variant-numeric: tabular-nums;
}
.sca-metrics span,
.sca-metrics small {
  color: var(--text-muted);
}
.sca-settings {
  background: var(--surface-raised);
  border: 1px solid var(--line);
  border-radius: 8px;
  padding: 16px;
  margin: 12px 0;
}
.sca-run {
  font-size: 13px;
  margin: 10px 0;
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}
.sca-impact {
  margin-top: 16px;
  padding: 14px;
  border: 1px solid var(--primary-border);
  border-left: 3px solid var(--primary);
  border-radius: 8px;
  background: var(--surface);
}
.sca-impact h3 {
  margin: 0;
  font-size: 16px;
}
.sca-impact__counts {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 8px;
  margin: 12px 0;
}
.sca-impact__counts > div {
  display: flex;
  align-items: flex-start;
  flex-direction: column;
  gap: 5px;
  padding: 9px 10px;
  border-radius: 6px;
  background: var(--surface-raised);
}
.sca-impact__counts strong {
  font-size: 23px;
  line-height: 1.25;
  font-variant-numeric: tabular-nums;
}
.sca-occurrence-results {
  scroll-margin-top: 14px;
}
.sca-error {
  color: var(--danger);
}
.sca-filters {
  margin: 14px 0;
}
.sca-section-heading,
.sca-evidence-heading {
  display: flex;
  align-items: center;
  gap: 10px;
}
.sca-section-heading h3,
.sca-evidence-heading h3,
.sca-evidence-heading h4 {
  margin: 0;
}
.sca-section-heading p {
  margin: 4px 0 12px;
}
.sca-inventory-heading {
  margin-bottom: 10px;
}
.sca-row-detail {
  display: block;
  color: var(--text-muted);
  overflow-wrap: anywhere;
}
.sca-more,
.sca-drawer-actions {
  margin-top: 12px;
}
.sca-advanced summary,
.sca-settings > summary {
  cursor: pointer;
  font-weight: 600;
}
.sca-advanced > .sca-settings__row {
  margin-top: 10px;
}
.sca-options {
  margin-top: 12px;
  padding-top: 10px;
  border-top: 1px solid var(--line);
}
.sca-inventory-details {
  margin-top: 12px;
  padding: 12px 0;
  border-top: 1px solid var(--line);
}
.sca-evidence-summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
  gap: 8px;
}
.sca-evidence-summary > div {
  min-width: 0;
  padding: 10px 12px;
  border: 1px solid var(--line);
  border-radius: 6px;
}
.sca-evidence-summary dt,
.sca-evidence-dimensions {
  color: var(--text-muted);
  font-size: 13px;
}
.sca-evidence-summary dd {
  margin: 4px 0 0;
  overflow-wrap: anywhere;
}
.sca-evidence-dimensions {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 18px;
}
.sca-call-path,
.sca-evidence-list {
  display: grid;
  gap: 6px;
  margin: 8px 0 0;
  padding-inline-start: 22px;
}
.sca-call-path li {
  padding: 7px 10px;
  border: 1px solid var(--line);
  border-radius: 6px;
  background: var(--surface);
  overflow-wrap: anywhere;
}
.sca-workspace code {
  overflow-wrap: anywhere;
}
.sca-fact {
  display: grid;
  grid-template-columns: 2fr 1fr auto;
  gap: 8px;
  padding: 10px 0;
  border-bottom: 1px solid var(--line);
}
.sca-fact .el-textarea {
  grid-column: 1/3;
}
pre {
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: var(--surface-raised);
  padding: 12px;
  border-radius: 6px;
  font-size: 12px;
  max-height: 440px;
  overflow: auto;
}
small {
  color: var(--text-muted);
  overflow-wrap: anywhere;
}
h4 {
  margin: 20px 0 8px;
}
@media (max-width: 800px) {
  .sca-metrics,
  .sca-impact__counts {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  .sca-fact {
    grid-template-columns: 1fr;
  }
  .sca-fact .el-textarea {
    grid-column: auto;
  }
  .sca-workspace {
    padding: 10px;
  }
}
</style>
