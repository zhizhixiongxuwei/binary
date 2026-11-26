<script setup lang="ts">
import { onScopeDispose, ref, shallowRef } from 'vue'

import { requestLiveJSON } from '@/api/live/client'
import { createIdempotencyKey } from '@/utils/idempotency'

type CLRAssembly = { name: string; version: string; culture?: string; publicKeyToken?: string }

type Inventory = {
  partial: boolean
  componentsComplete: boolean
  members: {
    path: string
    format: string
    status: string
    reason?: string
    dependencies?: string[]
    exports?: string[]
    nativeType?: string
    soname?: string
    managed?: boolean
    clrAssembly?: CLRAssembly
    clrAssemblyRefs?: CLRAssembly[]
    clrMetadataPartial?: boolean
  }[]
  components: {
    path: string
    name: string
    version?: string
    purl?: string
    licenses: string[]
    licenseEvidence?: string[]
    licensesComplete: boolean
    vulnerabilities: { id: string; severity: string; fixedVersion?: string }[]
    vulnerabilitiesComplete: boolean
  }[]
  diagnostics: string[]
}

type Run = { id: string; status: string; errorCode?: string; result?: Inventory }

const props = defineProps<{ taskId: string; fileId: string; path: string; canSubmit: boolean }>()
const endpoint = `/tasks/${encodeURIComponent(props.taskId)}/files/${encodeURIComponent(props.fileId)}/deep-scan`
const open = ref(false)
const loading = ref(false)
const starting = ref(false)
const failure = ref('')
const run = shallowRef<Run | null>(null)
const controller = new AbortController()
let timer: ReturnType<typeof setTimeout> | undefined
let launchKey: string | undefined

onScopeDispose(() => {
  controller.abort()
  clearTimeout(timer)
})

async function refresh() {
  if (loading.value || controller.signal.aborted) return
  clearTimeout(timer)
  loading.value = true
  try {
    const response = await requestLiveJSON<{ run: Run | null }>(endpoint, { signal: controller.signal })
    run.value = response.run
    failure.value = ''
    if (open.value && (run.value?.status === 'queued' || run.value?.status === 'running')) {
      timer = setTimeout(() => void refresh(), 2500)
    }
  } catch {
    if (!controller.signal.aborted) failure.value = '无法读取深度扫描记录，请刷新重试。'
  } finally {
    loading.value = false
  }
}

async function launch() {
  starting.value = true
  launchKey ??= createIdempotencyKey()
  try {
    await requestLiveJSON(endpoint, {
      method: 'POST',
      signal: controller.signal,
      headers: { 'Idempotency-Key': launchKey },
    })
    launchKey = undefined
    await refresh()
  } catch {
    if (!controller.signal.aborted) failure.value = '无法提交深度扫描，请重试。'
  } finally {
    starting.value = false
  }
}

function onToggle(event: Event) {
  const details = event.currentTarget as HTMLDetailsElement
  open.value = details.open
  if (details.open) void refresh()
  else clearTimeout(timer)
}
</script>

<template>
  <details class="surface-panel deep-scan" @toggle="onToggle">
    <summary>深度扫描</summary>
    <p>{{ path }}</p>
    <p v-if="failure" role="alert">{{ failure }}</p>
    <div class="deep-scan__actions">
      <el-button :loading="loading" @click="refresh">刷新</el-button>
      <el-button
        v-if="canSubmit"
        type="primary"
        :loading="starting"
        :disabled="loading || run?.status === 'queued' || run?.status === 'running'"
        @click="launch"
      >
        {{ run ? '重新扫描' : '启动扫描' }}
      </el-button>
    </div>
    <p v-if="run?.status === 'queued' || run?.status === 'running'" role="status">扫描正在处理。</p>
    <p v-if="run?.status === 'failed' || run?.status === 'cancelled'" role="status">
      扫描{{ run.status === 'failed' ? '失败' : '已取消' }} {{ run.errorCode }}
    </p>
    <div v-if="run?.result">
      <p role="status">
        {{ run.result.partial ? '扫描部分完成。' : '扫描完成。' }}
        {{ run.result.members.length }} 个成员，{{ run.result.components.length }} 个组件。
      </p>
      <p v-if="!run.result.componentsComplete">部分成员的组件身份无法确认。</p>
      <ul v-if="run.result.diagnostics.length" class="deep-scan__list">
        <li v-for="diagnostic in run.result.diagnostics" :key="diagnostic">{{ diagnostic }}</li>
      </ul>
      <details v-if="run.result.components.length">
        <summary>组件、许可证和漏洞</summary>
        <ul class="deep-scan__list">
          <li v-for="component in run.result.components" :key="`${component.path}|${component.purl ?? component.name}`">
            <strong>{{ component.name }} {{ component.version }}</strong>
            <div>{{ component.path }}</div>
            <div>
              许可证 {{ component.licenses.length ? component.licenses.join('、') : '未知' }}
              <span v-if="!component.licensesComplete">（证据不完整）</span>
            </div>
            <div v-if="component.licenseEvidence?.length">许可证来源 {{ component.licenseEvidence.join('、') }}</div>
            <div v-if="!component.vulnerabilitiesComplete">漏洞数据未完整核对。</div>
            <ul v-if="component.vulnerabilities.length">
              <li v-for="vulnerability in component.vulnerabilities" :key="vulnerability.id">
                {{ vulnerability.id }} {{ vulnerability.severity }}
                <span v-if="vulnerability.fixedVersion">，修复版本 {{ vulnerability.fixedVersion }}</span>
              </li>
            </ul>
          </li>
        </ul>
      </details>
      <details>
        <summary>成员及依赖</summary>
        <ul class="deep-scan__list">
          <li v-for="member in run.result.members" :key="member.path">
            <strong>{{ member.path }}</strong>
            <div>{{ member.format }} · {{ member.status }} <span v-if="member.reason">· {{ member.reason }}</span></div>
            <div v-if="member.soname">SONAME {{ member.soname }}</div>
            <div v-if="member.nativeType">库类型 {{ member.nativeType }}</div>
            <div v-if="member.managed">
              .NET 程序集
              <template v-if="member.clrAssembly">
                {{ member.clrAssembly.name }} {{ member.clrAssembly.version }}
                <span v-if="member.clrAssembly.culture">· {{ member.clrAssembly.culture }}</span>
                <span v-if="member.clrAssembly.publicKeyToken">· 公钥标记 {{ member.clrAssembly.publicKeyToken }}</span>
              </template>
            </div>
            <p v-if="member.clrMetadataPartial">CLR 元数据不完整。</p>
            <details v-if="member.clrAssemblyRefs?.length">
              <summary>.NET 程序集引用（{{ member.clrAssemblyRefs.length }}）</summary>
              <ul>
                <li v-for="(reference, index) in member.clrAssemblyRefs" :key="index">
                  {{ reference.name }} {{ reference.version }}
                  <span v-if="reference.culture">· {{ reference.culture }}</span>
                  <span v-if="reference.publicKeyToken">· 公钥标记 {{ reference.publicKeyToken }}</span>
                </li>
              </ul>
            </details>
            <div v-if="member.dependencies?.length">引用的库 {{ member.dependencies.join('、') }}</div>
            <div v-if="member.exports?.length">导出符号 {{ member.exports.join('、') }}</div>
          </li>
        </ul>
      </details>
    </div>
  </details>
</template>

<style scoped>
.deep-scan { padding: 14px 18px; overflow-wrap: anywhere; }
.deep-scan summary { cursor: pointer; font-weight: 600; }
.deep-scan__actions { display: flex; gap: 8px; }
.deep-scan__list { max-height: 23rem; overflow: auto; padding-inline-start: 1.4rem; }
.deep-scan__list > li { margin-block: 7px; }
</style>
