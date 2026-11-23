<script setup lang="ts">
import { analysisMessage } from '@/utils/analysisPresentation'
import {
  ArrowLeft,
  FileCode2,
  ShieldAlert,
  TimerReset,
} from 'lucide-vue-next'
import {
  computed,
  defineAsyncComponent,
  nextTick,
  onScopeDispose,
  shallowRef,
  useTemplateRef,
  watch,
} from 'vue'
import { useRoute, useRouter } from 'vue-router'

import { api, ApiError } from '@/api/client'
import { DEMO_TASK_IDS } from '@/api/demo/fixtures'
import { isDemoMode } from '@/api/runtime'
import type {
  FileDecompileRequest,
  FileNodeDetail,
  JsonValue,
  SourceNavigationTarget,
  TaskDetail,
  TaskEventMessage,
} from '@/api/types'
import StatePanel from '@/components/common/StatePanel.vue'
import DecompileProjectPanel from '@/components/tasks/decompile-projects/DecompileProjectPanel.vue'
import FileTreePanel from '@/components/tasks/FileTreePanel.vue'
import SampleRetentionNotice from '@/components/tasks/SampleRetentionNotice.vue'
import TaskAnalysisActions from '@/components/tasks/TaskAnalysisActions.vue'
import TaskActionBar from '@/components/tasks/TaskActionBar.vue'
import TaskDetailTabs, {
  type TaskDetailTab,
} from '@/components/tasks/TaskDetailTabs.vue'
import TaskExecutionLog from '@/components/tasks/TaskExecutionLog.vue'
import TaskResultTabs from '@/components/tasks/TaskResultTabs.vue'
import TaskStageProgress from '@/components/tasks/TaskStageProgress.vue'
import {
  toTaskExecutionLogEntry,
  type TaskExecutionLogEntry,
} from '@/components/tasks/taskExecutionLog'
import {
  isSampleDeleted,
  parseSampleExpiry,
} from '@/components/tasks/taskActions'
import type {
  TaskResultCommand,
  TaskResultCommandStates,
  TaskResultState,
  TaskResultStates,
  TaskResultTab,
} from '@/components/tasks/taskResultTypes'
import { taskResultTabsForInputType } from '@/components/tasks/taskResultProfile'
import { useTaskLifecycleActions } from '@/composables/useTaskLifecycleActions'
import { useTaskEvents } from '@/composables/useTaskEvents'
import { useReportDownload } from '@/composables/useReportDownload'
import { useSampleRetentionClock } from '@/composables/useSampleRetentionClock'
import { useSessionStore } from '@/stores/session'
import { formatBytes, formatDateTime } from '@/utils/formatters'
import { resolveSampleRetention } from '@/utils/sampleRetention'

const DemoDecompileResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? defineAsyncComponent(
        () => import('@/components/tasks/demo/DemoDecompileResult.vue'),
      )
    : null
const DemoVulnerabilityResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? defineAsyncComponent(
        () => import('@/components/tasks/demo/DemoVulnerabilityResult.vue'),
      )
    : null
const DemoReportResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? defineAsyncComponent(
        () => import('@/components/tasks/demo/DemoReportResult.vue'),
      )
    : null
const LiveDecompileResult =
  defineAsyncComponent(
    () => import('@/components/tasks/results/LiveDecompileResult.vue'),
  )
const LiveCAnalysisResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? null
    : defineAsyncComponent(
        () => import('@/components/tasks/c-analysis/CAnalysisWorkspace.vue'),
      )
const LiveJavaAnalysisResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? null
    : defineAsyncComponent(
        () => import('@/components/tasks/java-analysis/JavaAnalysisWorkspace.vue'),
      )
const LivePythonAnalysisResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? null
    : defineAsyncComponent(
        () => import('@/components/tasks/python-analysis/PythonAnalysisWorkspace.vue'),
      )
const LiveVulnerabilityResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? null
    : defineAsyncComponent(
        () => import('@/components/tasks/results/LiveVulnerabilityResult.vue'),
      )
const ScaWorkspace = defineAsyncComponent(() => import('@/components/tasks/sca/ScaWorkspace.vue'))
const LiveReportResult =
  import.meta.env.VITE_APP_MODE === 'demo'
    ? null
    : defineAsyncComponent(
        () => import('@/components/tasks/results/LiveReportResult.vue'),
      )

const DECOMPILE_PREVIEW_FORMATS = new Set([
  'pe',
  'pe32',
  'pe32+',
  'elf',
  'elf32',
  'elf64',
  'macho',
  'mach-o',
  'mach-o32',
  'mach-o64',
  'class',
  'java-class',
  'pyc',
  'python-bytecode',
  'dex',
  'apk',
  'jar',
])

const CONTAINER_PREVIEW_FORMATS = new Set([
  'docker-tar',
  'docker-archive',
  'oci-tar',
  'oci-archive',
  'ext2',
  'ext3',
  'ext4',
  'mbr-img',
  'gpt-img',
])

const props = defineProps<{
  taskId: string
  now?: Date
}>()

const emit = defineEmits<{
  returnList: []
}>()

const route = useRoute()
const router = useRouter()
const session = useSessionStore()
// 详情面板是任务结果的协调层：各结果组件独立加载数据，通过 stateChange 汇总出
// 页签状态；这里不复制反编译、检测或报告明细，避免形成第二份数据源。
const decompileResultState = shallowRef<TaskResultState>({
  status: 'loading',
})
const vulnerabilityResultState = shallowRef<TaskResultState>({
  status: 'loading',
})
const reportResultState = shallowRef<TaskResultState>({
  status: 'loading',
})
const cAnalysisResultState = shallowRef<TaskResultState>({
  status: 'loading',
})
const cAnalysisBusy = shallowRef(false)
const javaAnalysisResultState = shallowRef<TaskResultState>({
  status: 'loading',
})
const javaAnalysisBusy = shallowRef(false)
const pythonAnalysisResultState = shallowRef<TaskResultState>({
  status: 'loading',
})
const pythonAnalysisBusy = shallowRef(false)
const liveDecompileResult = useTemplateRef<{
  refresh: () => void
  openResult: (resultId: string) => Promise<boolean>
  openSource: (target: SourceNavigationTarget) => Promise<boolean>
}>(
  'liveDecompileResult',
)
// 结果页签按需挂载。来自 URL 或其他检测页的源码跳转可能早于组件实例出现，
// 因此先保存意图，等 nextTick/template ref 就绪后再真正打开项目和文件。
const pendingSourceTarget = shallowRef<SourceNavigationTarget>()
const liveCAnalysisResult = useTemplateRef<{
  refresh: () => void
  startProject: (projectId: string) => Promise<void>
}>('liveCAnalysisResult')
const pendingCAnalysisProjectId = shallowRef('')
const liveJavaAnalysisResult = useTemplateRef<{
  refresh: () => void
  startProject: (projectId: string) => Promise<void>
}>('liveJavaAnalysisResult')
const pendingJavaAnalysisProject = shallowRef<{
  taskId: string
  projectId: string
}>()
const livePythonAnalysisResult = useTemplateRef<{
  refresh: () => void
  startProject: (projectId: string) => Promise<void>
}>('livePythonAnalysisResult')
const pendingPythonAnalysisProject = shallowRef<{
  taskId: string
  projectId: string
}>()
const decompileProjectPanel = useTemplateRef<{ refresh: () => void }>(
  'decompileProjectPanel',
)
const liveVulnerabilityResult = useTemplateRef<{ refresh: () => void }>(
  'liveVulnerabilityResult',
)
const liveReportResult = useTemplateRef<{ refresh: () => void }>(
  'liveReportResult',
)
const task = shallowRef<TaskDetail | null>(null)
const analysisTarget = shallowRef<FileNodeDetail | null>(null)
const activeResultTab = shallowRef<TaskResultTab>('files')
const activeDetailTab = shallowRef<TaskDetailTab>('progress')
const executionLogEntries = shallowRef<readonly TaskExecutionLogEntry[]>([])
const executionLogKeys = new Set<string>()

const MAX_EXECUTION_LOG_ENTRIES = 500

const loading = shallowRef(true)
const errorMessage = shallowRef('')
const eventRefreshError = shallowRef('')
const actionMode = computed(() => (isDemoMode ? 'preview' as const : 'live' as const))
const lifecycleActions = useTaskLifecycleActions({
  mode: actionMode,
  updateTask(updatedTask) {
    if (updatedTask.id === props.taskId) task.value = updatedTask
  },
})
const taskDeleting = computed(
  () => task.value?.status.toUpperCase() === 'DELETING',
)
const projectExport = useReportDownload({ taskId: () => props.taskId, enabled: () => !isDemoMode })
const sampleClock = useSampleRetentionClock(
  () => [task.value?.sample_expires_at],
  { now: () => props.now },
)
const sampleRetention = computed(() =>
  resolveSampleRetention({
    sampleExpiresAt: task.value?.sample_expires_at,
    sampleDeletedAt: task.value?.sample_deleted_at,
    now: sampleClock.now.value,
  }),
)
const sampleExpired = computed(
  () => sampleRetention.value.status === 'expired',
)
const sampleDeleted = computed(
  () => sampleRetention.value.status === 'deleted',
)
// 文件真实类型和用户选择的分析模式共同决定可见页签；不在此处用扩展名猜测。
const visibleResultTabs = computed(() =>
  taskResultTabsForInputType(
    task.value?.input_type ?? '',
    task.value?.analysis_mode,
  ),
)
const isCreator = computed(
  () =>
    session.user !== null &&
    task.value !== null &&
    session.user.id === task.value.creator_id,
)
const taskEventsEnabled = computed(
  () => !isDemoMode && !loading.value && task.value?.id === props.taskId,
)
const scaTask = computed(() => task.value?.analysis_mode === 'sbom' || task.value?.analysis_mode === 'java_sca')
const scaScanComplete = computed(() =>
  task.value?.execution_status === 'SCAN_COMPLETED' || task.value?.execution_status === 'SCAN_PARTIAL',
)
const deferredResultStates = computed<TaskResultStates>(() => {
  if (!isDemoMode) {
    return {
      decompile: decompileResultState.value,
      'c-analysis': cAnalysisResultState.value,
      'java-analysis': javaAnalysisResultState.value,
      'python-analysis': pythonAnalysisResultState.value,
      vulnerabilities: vulnerabilityResultState.value,
      reports: reportResultState.value,
    }
  }

  const inputType = task.value?.input_type.trim().toLowerCase() ?? ''
  return {
    decompile: DECOMPILE_PREVIEW_FORMATS.has(inputType)
      ? { status: 'ready' }
      : {
          status: 'empty',
          title: '该输入类型没有反编译界面样例',
          description: '请选择 PE、ELF、Mach-O、CLASS、PYC、DEX、APK 或 JAR 示例任务查看。',
        },
    'c-analysis': {
      status: 'unavailable',
      title: '界面预览不执行 C 源码检测',
      description: '连接后端后可对已保存的类 C 源码项目发起检测。',
    },
    'java-analysis': {
      status: 'unavailable',
      title: '界面预览不执行 Java 源码检测',
      description: '连接后端后可对已保存的 Java 源码项目发起检测。',
    },
    'python-analysis': {
      status: 'unavailable',
      title: '界面预览不执行 Python 源码检测',
      description: '连接后端后可对已保存的 Python 源码项目发起检测。',
    },
    vulnerabilities: CONTAINER_PREVIEW_FORMATS.has(inputType)
      ? { status: 'ready' }
      : {
          status: 'empty',
          title: '该任务不是容器 / 磁盘镜像包',
          description: '容器漏洞界面样例仅对镜像包示例任务展示。',
        },
    reports: { status: 'ready' },
  }
})
const resultCommands = computed<TaskResultCommandStates>(() =>
  isDemoMode
    ? {}
    : {
        'refresh-decompile': {
          enabled: decompileResultState.value.status !== 'loading',
          pending: decompileResultState.value.status === 'loading',
        },
        'refresh-c-analysis': {
          enabled:
            cAnalysisResultState.value.status !== 'loading' &&
            !cAnalysisBusy.value,
          pending:
            cAnalysisResultState.value.status === 'loading' ||
            cAnalysisBusy.value,
        },
        'refresh-java-analysis': {
          enabled:
            javaAnalysisResultState.value.status !== 'loading' &&
            !javaAnalysisBusy.value,
          pending:
            javaAnalysisResultState.value.status === 'loading' ||
            javaAnalysisBusy.value,
        },
        'refresh-python-analysis': {
          enabled:
            pythonAnalysisResultState.value.status !== 'loading' &&
            !pythonAnalysisBusy.value,
          pending:
            pythonAnalysisResultState.value.status === 'loading' ||
            pythonAnalysisBusy.value,
        },
        'refresh-vulnerabilities': {
          enabled: vulnerabilityResultState.value.status !== 'loading',
          pending: vulnerabilityResultState.value.status === 'loading',
        },
        'refresh-reports': {
          enabled: reportResultState.value.status !== 'loading',
          pending: reportResultState.value.status === 'loading',
        },
      },
)
let loadGeneration = 0
let eventRefreshGeneration = 0
let eventRefreshTimer: ReturnType<typeof globalThis.setTimeout> | null = null
let activeEventRefresh: number | null = null

const eventStatuses = new Set<TaskDetail['status']>([
  'UPLOADING',
  'QUEUED',
  'VALIDATING',
  'IDENTIFYING',
  'EXTRACTING',
  'INDEXING',
  'SCANNING',
  'REPORTING',
  'SUCCEEDED',
  'PARTIAL_SUCCEEDED',
  'FAILED',
  'CANCEL_REQUESTED',
  'CANCELLED',
  'DELETING',
  'DELETED',
  'pending',
  'uploading',
  'queued',
  'running',
  'succeeded',
  'partial',
  'failed',
  'cancelled',
])

function payloadRecord(
  value: JsonValue,
): Readonly<Record<string, JsonValue>> | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return null
  }
  return value as Readonly<Record<string, JsonValue>>
}

function mergeTaskEvent(message: TaskEventMessage): void {
  // SSE 提供低延迟的局部字段，先乐观合并进当前任务；随后仍会拉取完整详情。
  // payload 中缺失或非法的字段必须保留服务端上一次已确认值。
  const currentTask = task.value
  if (!currentTask || currentTask.id !== props.taskId) return

  const event = message.data
  const payload = payloadRecord(event.payload)
  const payloadStatus = payload?.status
  const nextStatus =
    typeof payloadStatus === 'string' &&
    eventStatuses.has(payloadStatus as TaskDetail['status'])
      ? (payloadStatus as TaskDetail['status'])
      : currentTask.status
  const payloadProgress = payload?.progress
  const eventProgress =
    typeof payloadProgress === 'number'
      ? payloadProgress
      : typeof event.progress === 'number'
        ? event.progress
        : null
  const progress = eventProgress !== null && Number.isFinite(eventProgress)
    ? Math.min(
        Math.max(eventProgress, 0),
        100,
      )
    : currentTask.progress
  const payloadProgressIndeterminate = payload?.progress_indeterminate
  const progressIndeterminate =
    typeof payloadProgressIndeterminate === 'boolean'
      ? payloadProgressIndeterminate
      : event.progress_indeterminate
  const payloadStage = payload?.current_stage
  const payloadSampleDeletedAt = payload?.sample_deleted_at
  const sampleDeletedAt =
    payloadSampleDeletedAt === null
      ? null
      : typeof payloadSampleDeletedAt === 'string' &&
          isSampleDeleted(payloadSampleDeletedAt)
        ? payloadSampleDeletedAt
        : currentTask.sample_deleted_at
  const payloadSampleExpiresAt = payload?.sample_expires_at
  const sampleExpiresAt =
    typeof payloadSampleExpiresAt === 'string' &&
    parseSampleExpiry(payloadSampleExpiresAt) !== null
      ? payloadSampleExpiresAt
      : currentTask.sample_expires_at

  task.value = {
    ...currentTask,
    status: nextStatus,
    progress,
    progress_indeterminate: progressIndeterminate,
    current_stage:
      typeof payloadStage === 'string' && payloadStage
        ? payloadStage
        : event.stage || currentTask.current_stage || '',
    sample_expires_at: sampleExpiresAt,
    sample_deleted_at: sampleDeletedAt,
    updated_at: event.created_at || currentTask.updated_at || currentTask.created_at,
  }
}

function resetExecutionLog(): void {
  executionLogEntries.value = []
  executionLogKeys.clear()
}

function collectTaskEvent(
  message: TaskEventMessage,
): TaskExecutionLogEntry | null {
  // 断线重放可能收到重复事件；按稳定 key 去重，并限制 500 条避免长任务撑大页面内存。
  const entry = toTaskExecutionLogEntry(message)
  if (!entry || executionLogKeys.has(entry.key)) return null

  const entries = [...executionLogEntries.value, entry]
    .sort((left, right) => left.sequence - right.sequence)
    .slice(-MAX_EXECUTION_LOG_ENTRIES)
  executionLogEntries.value = entries
  executionLogKeys.clear()
  for (const current of entries) executionLogKeys.add(current.key)
  return entry
}

function clearEventRefreshTimer(): void {
  if (eventRefreshTimer === null) return
  globalThis.clearTimeout(eventRefreshTimer)
  eventRefreshTimer = null
}

async function refreshTaskFromEvent(
  taskId: string,
  loadVersion: number,
  refreshVersion: number,
): Promise<void> {
  activeEventRefresh = refreshVersion
  try {
    const refreshedTask = await api.getTask(taskId)
    if (
      loadVersion !== loadGeneration ||
      refreshVersion !== eventRefreshGeneration ||
      taskId !== props.taskId
    ) {
      return
    }
    task.value = refreshedTask
    eventRefreshError.value = ''
  } catch (error) {
    if (
      loadVersion !== loadGeneration ||
      refreshVersion !== eventRefreshGeneration ||
      taskId !== props.taskId
    ) {
      return
    }
    eventRefreshError.value =
      error instanceof ApiError ? error.message : '任务详情自动刷新失败'
  } finally {
    if (activeEventRefresh === refreshVersion) activeEventRefresh = null
  }
}

function scheduleEventRefresh(): void {
  // 一个后台阶段通常连续发出多条 task.* 事件；短暂防抖后读取一次完整任务，
  // 兼顾实时反馈与接口负载，并以 generation 拒绝任务切换后的迟到响应。
  clearEventRefreshTimer()
  const taskId = props.taskId
  const loadVersion = loadGeneration
  const refreshVersion = ++eventRefreshGeneration
  eventRefreshTimer = globalThis.setTimeout(() => {
    eventRefreshTimer = null
    void refreshTaskFromEvent(taskId, loadVersion, refreshVersion)
  }, 180)
}

function handleTaskEvent(message: TaskEventMessage): void {
  const logEntry = collectTaskEvent(message)
  // 专项完成事件只刷新对应结果域，避免每条日志都重载整个详情；task.* 事件则
  // 触发权威任务详情刷新，以校准状态、保留期和阶段字段。
  if (logEntry && message.data.type === 'decompile.completed') {
    void nextTick(() => {
      liveDecompileResult.value?.refresh()
      decompileProjectPanel.value?.refresh?.()
    })
  } else if (logEntry && message.data.type === 'trivy.completed') {
    void nextTick(() => liveVulnerabilityResult.value?.refresh())
  } else if (logEntry && message.data.type.startsWith('c_analysis.')) {
    void nextTick(() => liveCAnalysisResult.value?.refresh())
  } else if (logEntry && message.data.type.startsWith('java_analysis.')) {
    void nextTick(() => liveJavaAnalysisResult.value?.refresh())
  } else if (logEntry && message.data.type.startsWith('python_analysis.')) {
    void nextTick(() => livePythonAnalysisResult.value?.refresh())
  }
  const taskEvent = message.data.type.startsWith('task.') || message.event.startsWith('task.')
  if (taskEvent) mergeTaskEvent(message)
  // SCA completion updates the derived execution status through the run. It
  // does not emit a task.status_changed event for the original upload.
  if (taskEvent || (scaTask.value && logEntry?.analyzer === 'sca')) {
    scheduleEventRefresh()
  }
}

const taskEvents = useTaskEvents({
  taskId: () => props.taskId,
  enabled: taskEventsEnabled,
  onEvent: handleTaskEvent,
})
const taskEventStatusLabel = computed(() => {
  if (taskEvents.status.value === 'connected') return '实时事件已连接'
  if (taskEvents.status.value === 'reconnecting') {
    return `实时事件重连中（第 ${Math.max(taskEvents.retryAttempt.value, 1)} 次）`
  }
  return '正在连接实时事件'
})
const taskEventStatusTitle = computed(
  () => eventRefreshError.value || taskEvents.errorMessage.value || taskEventStatusLabel.value,
)
watch(
  () => taskEventsEnabled.value && scaTask.value
    && ['PREPARING', 'SCAN_QUEUED', 'SCANNING'].includes(task.value?.execution_status ?? ''),
  (active, _, onCleanup) => {
    if (!active) return
    const timer = globalThis.setInterval(() => {
      if (eventRefreshTimer === null && activeEventRefresh === null) scheduleEventRefresh()
    }, 5_000)
    onCleanup(() => globalThis.clearInterval(timer))
  },
)

function routeQueryString(value: unknown): string {
  return typeof value === 'string' ? value : ''
}

function routeQueryPositiveInteger(value: unknown, fallback = 1): number {
  const parsed = Number.parseInt(routeQueryString(value), 10)
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback
}

function sourceTargetFromRoute(): SourceNavigationTarget | undefined {
  // 源码定位写入查询参数后可刷新、复制并从检测结果返回。坐标在入口收敛为
  // 正整数范围，项目 ID 是判定该查询是否完整的最小必需字段。
  const projectId = routeQueryString(route.query.sourceProject)
  if (!projectId) return undefined
  const startLine = routeQueryPositiveInteger(route.query.startLine)
  const startColumn = routeQueryPositiveInteger(route.query.startColumn)
  const endLine = Math.max(
    routeQueryPositiveInteger(route.query.endLine, startLine),
    startLine,
  )
  const endColumn = Math.max(
    routeQueryPositiveInteger(
      route.query.endColumn,
      endLine === startLine ? startColumn + 1 : 1,
    ),
    endLine === startLine ? startColumn : 1,
  )
  const sourceFileId = routeQueryString(route.query.sourceFile)
  const path = routeQueryString(route.query.sourcePath)
  return {
    projectId,
    reveal: Boolean(routeQueryString(route.query.startLine)),
    ...(sourceFileId ? { sourceFileId } : {}),
    ...(path ? { path } : {}),
    startLine,
    startColumn,
    endLine,
    endColumn,
  }
}

function sourceTargetKey(target: SourceNavigationTarget | undefined): string {
  if (!target) return ''
  return [
    target.projectId,
    target.sourceFileId ?? '',
    target.path ?? '',
    target.startLine,
    target.startColumn,
    target.endLine,
    target.endColumn,
    target.reveal === false ? 'file' : 'range',
  ].join('\u0000')
}

let activeSourceTargetKey = ''

async function replaceSourceRoute(target: SourceNavigationTarget): Promise<void> {
  const targetKey = sourceTargetKey(target)
  activeSourceTargetKey = targetKey
  if (sourceTargetKey(sourceTargetFromRoute()) === targetKey) return
  // 使用 replace 而非 push，连续切换文件或漏洞不会为每次光标定位污染浏览器历史。
  await router.replace({
    query: {
      ...route.query,
      detail: 'results',
      result: 'decompile',
      sourceProject: target.projectId,
      sourceFile: target.sourceFileId,
      sourcePath: target.path,
      startLine: target.reveal === false ? undefined : String(target.startLine),
      startColumn: target.reveal === false ? undefined : String(target.startColumn),
      endLine: target.reveal === false ? undefined : String(target.endLine),
      endColumn: target.reveal === false ? undefined : String(target.endColumn),
    },
  })
}

async function openPendingSourceTarget(): Promise<void> {
  const workspace = liveDecompileResult.value
  const target = pendingSourceTarget.value
  if (!workspace || !target) return
  pendingSourceTarget.value = undefined
  await workspace.openSource(target)
}

function restoreSourceTarget(target: SourceNavigationTarget): void {
  activeSourceTargetKey = sourceTargetKey(target)
  pendingSourceTarget.value = target
  activeDetailTab.value = 'results'
  activeResultTab.value = 'decompile'
  void nextTick(() => openPendingSourceTarget())
}

function handleDecompileNavigationChange(target: SourceNavigationTarget): void {
  void replaceSourceRoute(target)
}

watch(liveDecompileResult, () => {
  void openPendingSourceTarget()
})

watch(
  () => route.query,
  () => {
    const target = sourceTargetFromRoute()
    const targetKey = sourceTargetKey(target)
    if (!target || targetKey === activeSourceTargetKey) return
    restoreSourceTarget(target)
  },
)

async function load(): Promise<void> {
  // taskId 切换会重置所有子域和待执行意图；loadGeneration 保证上一任务的响应
  // 即使更晚返回，也不能覆盖当前详情。
  const generation = ++loadGeneration
  eventRefreshGeneration += 1
  clearEventRefreshTimer()
  activeEventRefresh = null
  const taskId = props.taskId
  loading.value = true
  errorMessage.value = ''
  eventRefreshError.value = ''
  resetExecutionLog()
  lifecycleActions.reset()
  decompileResultState.value = { status: 'loading' }
  cAnalysisResultState.value = { status: 'loading' }
  cAnalysisBusy.value = false
  javaAnalysisResultState.value = { status: 'loading' }
  javaAnalysisBusy.value = false
  pythonAnalysisResultState.value = { status: 'loading' }
  pythonAnalysisBusy.value = false
  vulnerabilityResultState.value = { status: 'loading' }
  reportResultState.value = { status: 'loading' }
  const routeSourceTarget = sourceTargetFromRoute()
  activeResultTab.value = routeSourceTarget ? 'decompile' : 'files'
  activeDetailTab.value = routeSourceTarget ? 'results' : 'progress'
  pendingSourceTarget.value = routeSourceTarget
  activeSourceTargetKey = sourceTargetKey(routeSourceTarget)
  pendingCAnalysisProjectId.value = ''
  pendingJavaAnalysisProject.value = undefined
  pendingPythonAnalysisProject.value = undefined
  analysisTarget.value = null
  task.value = null
  try {
    const loadedTask = await api.getTask(taskId)
    if (generation !== loadGeneration || taskId !== props.taskId) return
    task.value = loadedTask
    if (scaTask.value && !routeSourceTarget) {
      activeResultTab.value = 'vulnerabilities'
      if (scaScanComplete.value) activeDetailTab.value = 'results'
    }
  } catch (error) {
    if (generation !== loadGeneration || taskId !== props.taskId) return
    errorMessage.value = error instanceof ApiError ? error.message : '任务详情读取失败'
  } finally {
    if (generation === loadGeneration && taskId === props.taskId) {
      loading.value = false
      if (pendingSourceTarget.value) {
        void nextTick(() => openPendingSourceTarget())
      }
    }
  }
}

watch(
  () => props.taskId,
  () => void load(),
  { immediate: true },
)

onScopeDispose(() => {
  loadGeneration += 1
  eventRefreshGeneration += 1
  clearEventRefreshTimer()
  lifecycleActions.reset()
})

function handleCancel(): void {
  if (task.value) void lifecycleActions.execute('cancel', task.value)
}

function handleRetry(): void {
  if (!task.value) return
  if (!sampleRetention.value.canReuseSample) {
    lifecycleActions.showFeedback(sampleRetention.value.actionReason)
    return
  }
  void lifecycleActions.execute('retry', task.value)
}

function handleDelete(): void {
  if (task.value) void lifecycleActions.execute('delete', task.value)
}

function handleResultCommand(command: TaskResultCommand): void {
  if (command === 'refresh-decompile') {
    liveDecompileResult.value?.refresh()
  } else if (command === 'refresh-vulnerabilities') {
    liveVulnerabilityResult.value?.refresh()
  } else if (command === 'refresh-reports') {
    liveReportResult.value?.refresh()
  } else if (command === 'refresh-c-analysis') {
    liveCAnalysisResult.value?.refresh()
  } else if (command === 'refresh-java-analysis') {
    liveJavaAnalysisResult.value?.refresh()
  } else if (command === 'refresh-python-analysis') {
    livePythonAnalysisResult.value?.refresh()
  }
}

function handleDecompileState(state: TaskResultState): void {
  decompileResultState.value = state
}

function handleDecompileCompleted(request: FileDecompileRequest): void {
  if (request.task_id !== props.taskId) return
  const wasActive = activeResultTab.value === 'decompile'
  activeResultTab.value = 'decompile'
  if (wasActive) {
    void nextTick(() => liveDecompileResult.value?.refresh())
  }
  void nextTick(() => decompileProjectPanel.value?.refresh?.())
}

function handleDecompileProjectDeleted(): void {
  void nextTick(() => liveDecompileResult.value?.refresh())
  void nextTick(() => liveCAnalysisResult.value?.refresh())
  void nextTick(() => liveJavaAnalysisResult.value?.refresh())
  void nextTick(() => livePythonAnalysisResult.value?.refresh())
}

function handleCAnalysisState(state: TaskResultState): void {
  cAnalysisResultState.value = state
}

function handleCAnalysisBusy(busy: boolean): void {
  cAnalysisBusy.value = busy
}

async function openCAnalysisSource(target: SourceNavigationTarget): Promise<void> {
  await replaceSourceRoute(target)
  restoreSourceTarget(target)
}

async function startCAnalysisProject(projectId: string): Promise<void> {
  // 先切换到结果页签，再等待异步组件挂载；pending ID 让“点击检测”不依赖渲染时序。
  pendingCAnalysisProjectId.value = projectId
  activeDetailTab.value = 'results'
  activeResultTab.value = 'c-analysis'
  await nextTick()
  await startPendingCAnalysisProject()
}

async function startPendingCAnalysisProject(): Promise<void> {
  const workspace = liveCAnalysisResult.value
  const projectId = pendingCAnalysisProjectId.value
  if (!workspace || !projectId) return
  pendingCAnalysisProjectId.value = ''
  await workspace.startProject(projectId)
}

watch(liveCAnalysisResult, () => {
  void startPendingCAnalysisProject()
})

function handleJavaAnalysisState(state: TaskResultState): void {
  javaAnalysisResultState.value = state
}

function handleJavaAnalysisBusy(busy: boolean): void {
  javaAnalysisBusy.value = busy
}

function handlePythonAnalysisState(state: TaskResultState): void {
  pythonAnalysisResultState.value = state
}

function handlePythonAnalysisBusy(busy: boolean): void {
  pythonAnalysisBusy.value = busy
}

async function openJavaAnalysisSource(target: SourceNavigationTarget): Promise<void> {
  await replaceSourceRoute(target)
  restoreSourceTarget(target)
}

async function openPythonAnalysisSource(target: SourceNavigationTarget): Promise<void> {
  await replaceSourceRoute(target)
  restoreSourceTarget(target)
}

async function startPythonAnalysisProject(projectId: string): Promise<void> {
  if (pythonAnalysisBusy.value) return
  pendingPythonAnalysisProject.value = { taskId: props.taskId, projectId }
  activeDetailTab.value = 'results'
  activeResultTab.value = 'python-analysis'
  await nextTick()
  await startPendingPythonAnalysisProject()
}

async function startPendingPythonAnalysisProject(): Promise<void> {
  const workspace = livePythonAnalysisResult.value
  const pending = pendingPythonAnalysisProject.value
  if (!pending) return
  if (pending.taskId !== props.taskId) {
    pendingPythonAnalysisProject.value = undefined
    return
  }
  if (!workspace) return
  pendingPythonAnalysisProject.value = undefined
  await workspace.startProject(pending.projectId)
}

watch(livePythonAnalysisResult, () => {
  void startPendingPythonAnalysisProject()
})

async function startJavaAnalysisProject(projectId: string): Promise<void> {
  if (javaAnalysisBusy.value) return
  pendingJavaAnalysisProject.value = { taskId: props.taskId, projectId }
  activeDetailTab.value = 'results'
  activeResultTab.value = 'java-analysis'
  await nextTick()
  await startPendingJavaAnalysisProject()
}

async function startPendingJavaAnalysisProject(): Promise<void> {
  const workspace = liveJavaAnalysisResult.value
  const pending = pendingJavaAnalysisProject.value
  if (!pending) return
  if (pending.taskId !== props.taskId) {
    pendingJavaAnalysisProject.value = undefined
  pendingPythonAnalysisProject.value = undefined
    return
  }
  if (!workspace) return
  pendingJavaAnalysisProject.value = undefined
  pendingPythonAnalysisProject.value = undefined
  await workspace.startProject(pending.projectId)
}

watch(liveJavaAnalysisResult, () => {
  void startPendingJavaAnalysisProject()
})

function openAnalysisFiles(): void {
  activeDetailTab.value = 'results'
  activeResultTab.value = 'files'
}

function openVulnerabilityResults(): void {
  activeDetailTab.value = 'results'
  activeResultTab.value = 'vulnerabilities'
}

function handleVulnerabilityState(state: TaskResultState): void {
  vulnerabilityResultState.value = state
}

function handleReportState(state: TaskResultState): void {
  reportResultState.value = state
}
</script>

<template>
  <StatePanel v-if="loading" class="surface-panel" kind="loading" />
  <StatePanel
    v-else-if="errorMessage"
    class="surface-panel"
    kind="error"
    :description="errorMessage"
    retryable
    @retry="load"
  />
  <div v-else-if="task" class="task-detail" :class="{ 'task-detail--source': activeDetailTab === 'results' && activeResultTab === 'decompile' }">
    <div
      v-if="lifecycleActions.feedbackMessage.value"
      class="action-feedback"
      role="status"
      aria-live="polite"
    >
      <span>{{ lifecycleActions.feedbackMessage.value }}</span>
      <el-button
        v-if="taskDeleting"
        text
        :icon="ArrowLeft"
        @click="emit('returnList')"
      >
        返回任务列表
      </el-button>
    </div>

    <p
      v-if="lifecycleActions.errorMessage.value"
      class="action-error"
      role="alert"
    >
      {{ lifecycleActions.errorMessage.value }}
    </p>

    <component :is="activeDetailTab === 'results' && activeResultTab === 'decompile' ? 'details' : 'div'" class="task-analysis-wrapper">
      <summary v-if="activeDetailTab === 'results' && activeResultTab === 'decompile'" class="task-analysis-summary">分析操作<span>查看可用操作</span></summary>
      <TaskAnalysisActions
      :task="task"
      :node="analysisTarget"
      :user-role="session.user?.role ?? null"
      :mode="actionMode"
      :sample-retention="sampleRetention"
      @open-files="openAnalysisFiles"
      @open-vulnerabilities="openVulnerabilityResults"
      @decompile-completed="handleDecompileCompleted"
      />
    </component>

    <TaskDetailTabs v-model:active-tab="activeDetailTab">
      <template #progress>
        <TaskStageProgress :task="task" :entries="executionLogEntries">
          <template v-if="scaTask && scaScanComplete" #actions>
            <el-button type="primary" @click="openVulnerabilityResults">查看分析结果</el-button>
          </template>
        </TaskStageProgress>

        <section v-if="task.error_message" class="error-band">
          <ShieldAlert :size="18" />
          <div>
            <strong>{{ task.error_code || 'TASK_ERROR' }}</strong>
            <span>{{ analysisMessage(task.error_message) }}</span>
            <details><summary>原始诊断</summary><p>{{ task.error_message }}</p></details>
          </div>
        </section>

        <TaskExecutionLog
          v-if="!isDemoMode"
          :entries="executionLogEntries"
          :connection-status="taskEvents.status.value"
          :connection-label="taskEventStatusLabel"
          :connection-title="taskEventStatusTitle"
        />
      </template>

      <template #results>
        <section v-if="sampleDeleted" class="expired-band" role="status">
          <TimerReset :size="18" />
          <div>
            <strong>任务原始样本已清理</strong>
            <span>该任务已不再保留可复用样本；不能重新检测或发起新的反编译。已保存的文件、反编译历史和报告仍可查看。</span>
          </div>
        </section>

        <section v-else-if="sampleExpired" class="expired-band" role="status">
          <TimerReset :size="18" />
          <div>
            <strong>样本保留期已到</strong>
            <span>等待后台清理；不能重新检测或发起新的反编译。已保存的文件、反编译历史和报告仍可查看。</span>
          </div>
        </section>

        <TaskResultTabs
          :sca="scaTask"
          v-model:active-tab="activeResultTab"
          :task-id="task.id"
          :mode="isDemoMode ? 'preview' : 'live'"
          :states="deferredResultStates"
          :commands="resultCommands"
          :visible-tabs="visibleResultTabs"
          :managed-tabs="
            isDemoMode
              ? []
              : ['decompile', 'c-analysis', 'java-analysis', 'python-analysis', 'vulnerabilities', 'reports']
          "
          @command="handleResultCommand"
        >
          <template #files="{ taskId: resultTaskId }">
            <FileTreePanel
              :task-id="resultTaskId"
              :sample-retention="sampleRetention"
              @node-detail-change="analysisTarget = $event"
            />
          </template>
          <template #decompile>
            <div class="retained-result">
              <SampleRetentionNotice
                v-if="!sampleRetention.canReuseSample"
                :retention="sampleRetention"
                history-label="反编译历史结果"
              />
              <DemoDecompileResult
                v-if="isDemoMode && task.id !== DEMO_TASK_IDS.apk"
                :task-id="task.id"
                :task-name="task.original_filename || task.name"
                :input-type="task.input_type"
              />
              <LiveDecompileResult
                v-else
                ref="liveDecompileResult"
                :task-id="task.id"
                @state-change="handleDecompileState"
                @navigation-change="handleDecompileNavigationChange"
              />
            </div>
          </template>
          <template #c-analysis>
            <LiveCAnalysisResult
              :execution-entries="executionLogEntries"
              v-if="!isDemoMode"
              ref="liveCAnalysisResult"
              :task-id="task.id"
              :user-role="session.user?.role ?? null"
              @busy-change="handleCAnalysisBusy"
              @state-change="handleCAnalysisState"
              @open-source="openCAnalysisSource"
            />
          </template>
          <template #java-analysis>
            <LiveJavaAnalysisResult
              :execution-entries="executionLogEntries"
              v-if="!isDemoMode"
              ref="liveJavaAnalysisResult"
              :task-id="task.id"
              :user-role="session.user?.role ?? null"
              @busy-change="handleJavaAnalysisBusy"
              @state-change="handleJavaAnalysisState"
              @open-source="openJavaAnalysisSource"
            />
          </template>
          <template #python-analysis>
            <LivePythonAnalysisResult
              :execution-entries="executionLogEntries"
              v-if="!isDemoMode"
              ref="livePythonAnalysisResult"
              :task-id="task.id"
              :user-role="session.user?.role ?? null"
              @busy-change="handlePythonAnalysisBusy"
              @state-change="handlePythonAnalysisState"
              @open-source="openPythonAnalysisSource"
            />
          </template>
          <template #vulnerabilities>
            <DemoVulnerabilityResult
              v-if="isDemoMode"
              :task-id="task.id"
              :task-name="task.original_filename || task.name"
            />
            <ScaWorkspace
              v-else-if="task.analysis_mode === 'sbom' || task.analysis_mode === 'java_sca'"
              :key="task.id"
              :task-id="task.id"
              :mode="task.analysis_mode"
              :input-type="task.input_type"
              :user-role="session.user?.role ?? null"
              @state-change="handleVulnerabilityState"
              @run-queued="scheduleEventRefresh"
            />
            <LiveVulnerabilityResult
              v-else
              ref="liveVulnerabilityResult"
              :task-id="task.id"
              @state-change="handleVulnerabilityState"
            />
          </template>
          <template #reports>
            <DemoReportResult
              v-if="isDemoMode"
              :task-id="task.id"
              :task-name="task.original_filename || task.name"
              :input-type="task.input_type"
              :task-status="task.status"
            />
            <LiveReportResult
              v-else
              ref="liveReportResult"
              :task-id="task.id"
              :task-status="task.status"
              :user-role="session.user?.role ?? null"
              @state-change="handleReportState"
            />
          </template>
        </TaskResultTabs>
      </template>

      <template #information>
        <TaskActionBar
          :task="task"
          :mode="actionMode"
          :user-role="session.user?.role ?? null"
          :is-creator="isCreator"
          :now="sampleClock.now.value"
          :pending-action="lifecycleActions.pendingAction.value"
          :exporting="Boolean(projectExport.pendingKey.value)"
          :export-error="projectExport.error.value"
          @export-project="projectExport.downloadProjectInfo"
          @cancel="handleCancel"
          @retry="handleRetry"
          @delete="handleDelete"
        />

        <div class="detail-grid">
          <section class="detail-section surface-panel">
            <header><FileCode2 :size="17" /><h2>输入信息</h2></header>
            <dl>
              <div><dt>文件名</dt><dd>{{ task.original_filename || task.name }}</dd></div>
              <div><dt>输入类型</dt><dd>{{ task.input_type }}</dd></div>
              <div><dt>分析模式</dt><dd>{{ task.analysis_mode === 'sbom' ? 'SBOM 清单扫描' : task.analysis_mode === 'java_sca' ? 'Java 组件漏洞分析' : task.analysis_mode === 'binary' ? '二进制分析' : task.analysis_mode === 'archive' ? '压缩包分析' : task.analysis_mode === 'container' ? '容器/映像分析' : '历史任务' }}</dd></div>
              <div><dt>文件大小</dt><dd>{{ formatBytes(task.size_bytes) }}</dd></div>
              <div><dt>SHA-256</dt><dd class="mono hash">{{ task.sha256 || '—' }}</dd></div>
            </dl>
          </section>

          <section class="detail-section surface-panel">
            <header><TimerReset :size="17" /><h2>任务记录</h2></header>
            <dl>
              <div><dt>任务编号</dt><dd class="mono">{{ task.id }}</dd></div>
              <div><dt>创建者</dt><dd>{{ task.creator_name }}</dd></div>
              <div><dt>创建时间</dt><dd>{{ formatDateTime(task.created_at) }}</dd></div>
              <div><dt>样本到期</dt><dd>{{ formatDateTime(task.sample_expires_at) }}</dd></div>
              <div v-if="task.sample_deleted_at">
                <dt>样本删除</dt>
                <dd>{{ formatDateTime(task.sample_deleted_at) }}</dd>
              </div>
            </dl>
          </section>
        </div>

        <DecompileProjectPanel
          v-if="!isDemoMode"
          ref="decompileProjectPanel"
          :task-id="task.id"
          :user-role="session.user?.role ?? null"
          :enabled="activeDetailTab === 'information'"
          @deleted="handleDecompileProjectDeleted"
          @analyze="startCAnalysisProject"
          @analyze-java="startJavaAnalysisProject"
          @analyze-python="startPythonAnalysisProject"
        />
      </template>
    </TaskDetailTabs>
  </div>
</template>

<style scoped>
.task-detail {
  display: grid;
  gap: 16px;
  container-type: inline-size;
}

.retained-result {
  min-width: 0;
}

.detail-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 16px;
}

.detail-section {
  overflow: hidden;
}

.detail-section header {
  display: flex;
  min-height: 56px;
  align-items: center;
  gap: 8px;
  padding: 0 20px;
  border-bottom: 1px solid var(--line);
  color: var(--primary-hover);
}

.detail-section h2 {
  margin: 0;
  color: var(--ink-800);
  font-size: 14px;
}

.detail-section dl {
  margin: 0;
}

.detail-section dl div {
  display: grid;
  min-height: 44px;
  grid-template-columns: 110px minmax(0, 1fr);
  align-items: center;
  padding: 12px 20px;
  border-bottom: 1px solid var(--line);
}

.detail-section dl div:last-child {
  border-bottom: 0;
}

.detail-section dt {
  color: var(--ink-600);
  font-size: 12px;
}

.detail-section dd {
  min-width: 0;
  margin: 0;
  overflow: hidden;
  color: var(--ink-800);
  font-size: 13px;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.hash {
  font-size: 12px !important;
}

.error-band {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 13px 15px;
  border: 1px solid var(--danger-border);
  border-left: 3px solid var(--danger);
  border-radius: var(--radius-sm);
  color: var(--danger);
  background: var(--danger-soft);
}

.partial-band {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 13px 15px;
  border: 1px solid var(--warning-border);
  border-left: 3px solid var(--warning);
  border-radius: var(--radius-sm);
  color: var(--warning);
  background: var(--warning-soft);
}

.expired-band {
  display: flex;
  align-items: flex-start;
  gap: 10px;
  padding: 13px 15px;
  border: 1px solid var(--line-strong);
  border-left: 3px solid var(--ink-600);
  border-radius: var(--radius-sm);
  color: var(--ink-800);
  background: var(--surface-raised);
}

.expired-band strong,
.expired-band span {
  display: block;
}

.expired-band strong {
  font-size: 12px;
}

.expired-band span {
  margin-top: 4px;
  color: var(--ink-600);
  font-size: 13px;
}

.action-feedback {
  display: flex;
  min-height: 38px;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 12px;
  border-left: 3px solid var(--primary);
  color: var(--ink-800);
  background: var(--primary-soft);
  border-radius: var(--radius-sm);
  font-size: 12px;
}

.action-error {
  margin: 0;
  padding: 9px 12px;
  border-left: 3px solid var(--danger);
  color: var(--danger);
  background: var(--danger-soft);
  border-radius: var(--radius-sm);
  font-size: 12px;
}

.partial-band strong,
.partial-band span {
  display: block;
}

.partial-band strong {
  color: var(--warning);
  font-size: 12px;
}

.partial-band span {
  margin-top: 4px;
  color: var(--warning);
  font-size: 13px;
}

.error-band strong,
.error-band span {
  display: block;
}

.error-band strong {
  font-family: "IBM Plex Mono", Consolas, monospace;
  font-size: 12px;
}

.error-band span {
  margin-top: 4px;
  color: var(--danger);
  font-size: 13px;
}

.task-analysis-summary { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 34px; padding: 6px 12px; border: 1px solid var(--line); border-radius: 8px; background: var(--surface); color: var(--ink-700); font-size: 12px; cursor: pointer; list-style: none; }
.task-analysis-summary span { color: var(--primary); font-size: 11px; }
.task-analysis-wrapper[open] .task-analysis-summary { margin-bottom: 8px; }
.task-detail--source { gap: 10px; }
.task-detail--source :deep(.detail-tabs__list) { min-height: 40px; padding: 3px; }
.task-detail--source :deep(.detail-tabs__tab) { min-height: 34px; padding-block: 6px; }
.task-detail--source :deep(.task-result-workspace__tab) { min-height: 39px; padding-block: 6px; }
.task-detail--source :deep(.result-pane__toolbar) { min-height: 36px; padding: 5px 12px; }
.task-detail--source :deep(.result-pane__command) { height: 26px; min-width: 26px; }

@container (max-width: 620px) {
  .detail-grid {
    grid-template-columns: 1fr;
  }
}
</style>
