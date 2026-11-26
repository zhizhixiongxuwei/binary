<script setup lang="ts">
import { computed, onMounted, ref, shallowRef, watch } from 'vue'

import { alertFields, alertStateLabels, newAlertRule, type AlertDefinition, type AlertEvaluation, type AlertState } from '@/api/alertCenter'
import { api } from '@/api/client'
import { requestLiveJSON } from '@/api/live/client'
import type { ScanTask } from '@/api/types'
import AlertRuleEditor from '@/components/alerts/AlertRuleEditor.vue'
import PageHeader from '@/components/common/PageHeader.vue'
import { useSessionStore } from '@/stores/session'
import { formatDateTime } from '@/utils/formatters'

type Policy = {
  id: string
  name: string
  version: number
  enabled: boolean
  definition: AlertDefinition
  updatedAt: string
}

type Alert = {
  id: string
  taskId: string
  taskName: string
  policyName: string
  policyVersion: number
  evaluation: AlertEvaluation
  createdAt: string
  acknowledgedAt?: string
}

const session = useSessionStore()
const canManage = computed(() => session.hasRole(['administrator', 'operator']))
const activeTab = ref('alerts')
const policies = shallowRef<Policy[]>([])
const records = shallowRef<Alert[]>([])
const alertState = ref<AlertState>('matched')
const nextCursor = ref('')
const alertsLoading = ref(false)
const policiesLoading = ref(false)
const saving = ref(false)
const previewing = ref(false)
const editing = ref(false)
const errorMessage = ref('')
const previewResult = shallowRef<AlertEvaluation>()
const draftID = ref('')
const draftVersion = ref(0)
const name = ref('')
const enabled = ref(true)
const definition = ref<AlertDefinition>({ scope: 'component', rule: newAlertRule() })
const selectedTask = ref('')
const tasks = shallowRef<ScanTask[]>([])
const tasksLoading = ref(false)
let alertRequest = 0
let searchRequest = 0

async function loadAlerts(append = false): Promise<void> {
  const sequence = ++alertRequest
  alertsLoading.value = true
  errorMessage.value = ''
  if (!append) {
    nextCursor.value = ''
    records.value = []
  }
  const params = new URLSearchParams({ state: alertState.value })
  if (append && nextCursor.value) params.set('before', nextCursor.value)
  try {
    const result = await requestLiveJSON<{ items: Alert[]; nextCursor: string }>('/alerts?' + params.toString())
    if (sequence !== alertRequest) return
    records.value = append ? [...records.value, ...result.items] : result.items
    nextCursor.value = result.nextCursor
  } catch (error) {
    if (sequence === alertRequest) reportError(error, '获取告警记录失败。')
  } finally {
    if (sequence === alertRequest) alertsLoading.value = false
  }
}

async function loadPolicies(): Promise<void> {
  policiesLoading.value = true
  try {
    const result = await requestLiveJSON<{ items: Policy[] }>('/alert-policies')
    policies.value = result.items
  } catch (error) {
    reportError(error, '读取告警策略失败。')
  } finally {
    policiesLoading.value = false
  }
}

function edit(policy?: Policy): void {
  draftID.value = policy?.id ?? ''
  draftVersion.value = policy?.version ?? 0
  name.value = policy?.name ?? ''
  enabled.value = policy?.enabled ?? true
  definition.value = policy ? JSON.parse(JSON.stringify(policy.definition)) as AlertDefinition : { scope: 'component', rule: newAlertRule() }
  selectedTask.value = ''
  previewResult.value = undefined
  errorMessage.value = ''
  editing.value = true
  void searchTasks('')
}

async function save(): Promise<void> {
  if (!name.value.trim() || saving.value) return
  saving.value = true
  errorMessage.value = ''
  try {
    const path = draftID.value ? '/alert-policies/' + encodeURIComponent(draftID.value) : '/alert-policies'
    await requestLiveJSON(path, {
      method: draftID.value ? 'PUT' : 'POST',
      body: JSON.stringify({ name: name.value, enabled: enabled.value, version: draftVersion.value, definition: definition.value }),
    })
    editing.value = false
    await loadPolicies()
  } catch (error) {
    reportError(error, '保存告警策略失败。')
  } finally {
    saving.value = false
  }
}

async function searchTasks(query: string): Promise<void> {
  const owner = session.user?.id
  if (!owner) return
  const sequence = ++searchRequest
  tasksLoading.value = true
  try {
    const page = await api.listTasks({ keyword: query, page_size: 50, creator: owner })
    if (sequence === searchRequest) tasks.value = page.items.filter((task) => task.creator_id === owner)
  } catch (error) {
    if (sequence === searchRequest) reportError(error, '搜索任务失败。')
  } finally {
    if (sequence === searchRequest) tasksLoading.value = false
  }
}

async function preview(): Promise<void> {
  if (!selectedTask.value || previewing.value) return
  previewing.value = true
  errorMessage.value = ''
  previewResult.value = undefined
  try {
    const result = await requestLiveJSON<{ evaluation: AlertEvaluation }>('/alert-policies/preview', {
      method: 'POST', body: JSON.stringify({ taskId: selectedTask.value, definition: definition.value }),
    })
    previewResult.value = result.evaluation
  } catch (error) {
    reportError(error, '试运行失败。')
  } finally {
    previewing.value = false
  }
}

async function acknowledge(item: Alert): Promise<void> {
  try {
    await requestLiveJSON('/alerts/' + encodeURIComponent(item.id) + '/ack', { method: 'POST' })
    records.value = records.value.map((record) => record.id === item.id ? { ...record, acknowledgedAt: new Date().toISOString() } : record)
  } catch (error) {
    reportError(error, '确认告警失败。')
  }
}

function reportError(error: unknown, fallback: string): void {
  errorMessage.value = error instanceof Error ? error.message : fallback
}

watch(alertState, () => { void loadAlerts() })
watch([definition, selectedTask], () => { previewResult.value = undefined }, { deep: true })
watch(activeTab, (value) => {
  errorMessage.value = ''
  if (value === 'policies' && canManage.value) void loadPolicies()
})
onMounted(() => void loadAlerts())
</script>

<template>
  <div class="page-view">
    <PageHeader title="告警中心" />
    <section class="surface-panel alerts-panel">
      <el-tabs v-model="activeTab">
        <el-tab-pane name="alerts" label="告警记录">
          <div class="alerts-toolbar">
            <el-select v-model="alertState" aria-label="评估状态">
              <el-option v-for="(label, state) in alertStateLabels" :key="state" :label="label" :value="state" />
            </el-select>
            <el-button :loading="alertsLoading" @click="loadAlerts()">刷新</el-button>
          </div>
          <p v-if="!alertsLoading && !records.length">暂无该状态的记录。</p>
          <article v-for="item in records" :key="item.id" class="alert-record">
            <div class="alert-record__header">
              <strong>{{ item.policyName }} · v{{ item.policyVersion }}</strong>
              <span>{{ formatDateTime(item.createdAt) }}</span>
              <el-button v-if="item.evaluation.state === 'matched' && !item.acknowledgedAt" text
                @click="acknowledge(item)">标为已确认</el-button>
              <span v-else-if="item.acknowledgedAt">已确认</span>
            </div>
            <RouterLink :to="{ name: 'task-detail', params: { id: item.taskId } }">{{ item.taskName }}</RouterLink>
            <details v-if="item.evaluation.evidence.length">
              <summary>命中证据（{{ item.evaluation.matchRows }} 项）</summary>
              <ul>
                <li v-for="(evidence, index) in item.evaluation.evidence" :key="index">
                  {{ evidence.path || evidence.name || '任务' }}
                  <template v-if="evidence.field"> · {{ alertFields[evidence.field] }} {{ evidence.value }}</template>
                </li>
              </ul>
            </details>
          </article>
          <el-button v-if="nextCursor" :loading="alertsLoading" @click="loadAlerts(true)">加载更多</el-button>
        </el-tab-pane>
        <el-tab-pane v-if="canManage" name="policies" label="策略管理">
          <div class="alerts-toolbar">
            <el-button type="primary" @click="edit()">创建策略</el-button>
            <el-button :loading="policiesLoading" @click="loadPolicies">刷新</el-button>
          </div>
          <el-table v-loading="policiesLoading" :data="policies" empty-text="暂无策略">
            <el-table-column prop="name" label="名称" min-width="145" />
            <el-table-column label="状态" width="98">
              <template #default="{ row }">{{ row.enabled ? '已启用' : '已停用' }}</template>
            </el-table-column>
            <el-table-column prop="version" label="版本" width="85" />
            <el-table-column label="操作" width="92">
              <template #default="{ row }"><el-button text @click="edit(row)">编辑</el-button></template>
            </el-table-column>
          </el-table>
          <form v-if="editing" class="alert-policy-editor" @submit.prevent="save">
            <h2>{{ draftID ? '编辑策略' : '创建策略' }}</h2>
            <div class="alerts-toolbar policy-basics">
              <label>策略名称 <el-input v-model="name" maxlength="120" /></label>
              <label>
                匹配范围
                <el-select v-model="definition.scope" aria-label="匹配范围">
                  <el-option label="同一组件" value="component" />
                  <el-option label="整个任务" value="task" />
                </el-select>
              </label>
              <el-checkbox v-model="enabled">启用</el-checkbox>
            </div>
            <AlertRuleEditor v-model="definition.rule" />
            <div class="alerts-toolbar">
              <el-select v-model="selectedTask" filterable remote allow-create clearable placeholder="搜索任务或粘贴任务 ID"
                aria-label="试运行任务" :remote-method="searchTasks" :loading="tasksLoading">
                <el-option v-for="item in tasks" :key="item.id" :label="item.name" :value="item.id" />
              </el-select>
              <el-button :disabled="!selectedTask" :loading="previewing" @click="preview">试运行</el-button>
              <span v-if="previewResult" role="status">{{ alertStateLabels[previewResult.state] }} · {{ previewResult.matchRows }} 项</span>
            </div>
            <ul v-if="previewResult?.evidence.length" class="preview-evidence">
              <li v-for="(evidence, index) in previewResult.evidence" :key="index">
                {{ evidence.path || evidence.name || '任务' }}
                <template v-if="evidence.field"> · {{ alertFields[evidence.field] }} {{ evidence.value }}</template>
              </li>
            </ul>
            <div class="alerts-toolbar">
              <el-button type="primary" native-type="submit" :disabled="!name.trim()" :loading="saving">保存策略</el-button>
              <el-button @click="editing = false">取消</el-button>
            </div>
          </form>
        </el-tab-pane>
      </el-tabs>
      <p v-if="errorMessage" class="alert-error" role="alert">{{ errorMessage }}</p>
    </section>
  </div>
</template>

<style scoped>
.alerts-panel { padding: 16px 20px 20px; }
.alerts-toolbar, .alert-record__header { display: flex; gap: 8px 12px; flex-wrap: wrap; align-items: center; }
.alerts-toolbar .el-select { width: min(100%, 240px); }
.alert-record { display: grid; gap: 6px; padding: 14px 0; border-bottom: 1px solid var(--el-border-color); overflow-wrap: anywhere; }
.alert-record__header span { color: var(--el-text-color-secondary); }
.alert-record a, .alert-error { width: fit-content; }
.alert-record details summary { cursor: pointer; }
.alert-policy-editor { margin-top: 20px; padding-top: 18px; border-top: 1px solid var(--el-border-color); display: grid; gap: 16px; }
.alert-policy-editor h2 { margin: 0; font-size: 16px; }
.policy-basics label { display: grid; gap: 6px; }
.preview-evidence { margin: 0; }
.alert-error { color: var(--el-color-danger); }
</style>
