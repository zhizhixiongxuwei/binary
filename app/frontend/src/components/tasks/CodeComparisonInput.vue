<script lang="ts">
export type CodeComparisonInputValue = {
  format: 'text' | 'profile' | 'project'
  tool: 'ida' | 'ghidra'
  architecture: string
  content: string
  projectId: string
  entry: string
}
</script>

<script setup lang="ts">
import { onScopeDispose, ref, shallowRef, watch } from 'vue'
import { requestLiveJSON } from '@/api/live/client'

type CodeFunction = { name: string; entry: string; partial: boolean }
type CodeProject = { id: string; displayName: string; functions?: CodeFunction[] }

const props = defineProps<{ label: string; projectPath: string; disabled: boolean }>()
const input = defineModel<CodeComparisonInputValue>({ required: true })
const projects = shallowRef<CodeProject[]>([])
const functions = shallowRef<CodeFunction[]>([])
const loadingProjects = ref(false)
const loadingFunctions = ref(false)
const projectError = ref('')
const fileError = ref('')
let projectRequest: AbortController | undefined
let functionRequest: AbortController | undefined
let fileOperation = 0

onScopeDispose(() => {
  projectRequest?.abort()
  functionRequest?.abort()
  fileOperation++
})

async function searchProjects(query: string): Promise<void> {
  projectRequest?.abort()
  const controller = new AbortController()
  projectRequest = controller
  loadingProjects.value = true
  projectError.value = ''
  try {
    const params = new URLSearchParams({ q: query })
    const response = await requestLiveJSON<{ items: CodeProject[] }>(props.projectPath + '?' + params, {
      signal: controller.signal,
    })
    if (!controller.signal.aborted) projects.value = response.items
  } catch {
    if (!controller.signal.aborted) projectError.value = '无法读取 Ghidra 项目，请重新搜索。'
  } finally {
    if (projectRequest === controller) loadingProjects.value = false
  }
}

async function searchFunctions(query: string): Promise<void> {
  functionRequest?.abort()
  if (!input.value.projectId) {
    functions.value = []
    loadingFunctions.value = false
    return
  }
  const controller = new AbortController()
  functionRequest = controller
  loadingFunctions.value = true
  projectError.value = ''
  try {
    const params = new URLSearchParams({ projectId: input.value.projectId, q: query })
    const response = await requestLiveJSON<{ items: CodeProject[] }>(props.projectPath + '?' + params, {
      signal: controller.signal,
    })
    if (!controller.signal.aborted) functions.value = response.items[0]?.functions ?? []
  } catch {
    if (!controller.signal.aborted) projectError.value = '无法读取函数，请重新选择或搜索。'
  } finally {
    if (functionRequest === controller) loadingFunctions.value = false
  }
}

watch(() => input.value.format, (format) => {
  fileError.value = ''
  fileOperation++
  if (format === 'project') {
    void searchProjects('')
    if (input.value.projectId) void searchFunctions('')
  }
})

watch(() => input.value.projectId, () => {
  input.value.entry = ''
  void searchFunctions('')
})

async function readFile(event: Event): Promise<void> {
  const control = event.currentTarget as HTMLInputElement
  const file = control.files?.[0]
  if (!file) return
  control.value = ''
  fileError.value = ''
  const operation = ++fileOperation
  if (file.size > 2 * 1024 ** 2) {
    fileError.value = '片段文件上限为 2 MiB。'
    return
  }
  try {
    const content = await file.text()
    if (operation === fileOperation) input.value.content = content
  } catch {
    if (operation === fileOperation) fileError.value = '无法读取片段文件。'
  }
}
</script>

<template>
  <fieldset class="code-input" :disabled="disabled">
    <legend>{{ label }}</legend>
    <el-select v-model="input.format" :aria-label="label + '输入方式'" :disabled="disabled">
      <el-option label="反汇编文本" value="text" />
      <el-option label="结构化 JSONL 文件" value="profile" />
      <el-option label="已发布的 Ghidra 项目" value="project" />
    </el-select>
    <template v-if="input.format === 'project'">
      <el-select
        v-model="input.projectId" :aria-label="label + ' Ghidra 项目'" :disabled="disabled"
        :loading="loadingProjects" placeholder="搜索并选择项目" filterable remote clearable :remote-method="searchProjects"
      >
        <el-option v-for="project in projects" :key="project.id" :label="project.displayName" :value="project.id" />
      </el-select>
      <el-select
        v-model="input.entry" :aria-label="label + '函数'" :disabled="disabled || !input.projectId"
        :loading="loadingFunctions" placeholder="整个项目，或搜索一个函数" filterable remote clearable :remote-method="searchFunctions"
      >
        <el-option
          v-for="item in functions" :key="item.entry"
          :label="item.name + ' · ' + item.entry + (item.partial ? '（部分）' : '')" :value="item.entry"
        />
      </el-select>
    </template>
    <template v-else>
      <el-select v-model="input.tool" :aria-label="label + '反汇编工具'" :disabled="disabled">
        <el-option label="IDA" value="ida" />
        <el-option label="Ghidra" value="ghidra" />
      </el-select>
      <el-input
        v-if="input.format === 'text'" v-model="input.architecture" :aria-label="label + '指令架构'"
        :disabled="disabled" :maxlength="80" placeholder="指令架构（可选，例如 x86_64）"
      />
      <el-input
        v-model="input.content" :aria-label="label + '代码内容'" type="textarea" :disabled="disabled" :rows="6"
        :maxlength="2097152"
        :placeholder="input.format === 'text' ? '粘贴反汇编指令列表' : '粘贴 native-profile-v1 JSONL'"
      />
      <label class="code-input__file">
        <span>导入片段文件</span>
        <input
          type="file" :aria-label="label + '片段文件'" :disabled="disabled"
          :accept="input.format === 'text' ? '.txt,.asm,.s,.lst' : '.jsonl'" @change="readFile"
        />
      </label>
    </template>
    <p v-if="fileError || projectError" role="alert">{{ fileError || projectError }}</p>
  </fieldset>
</template>

<style scoped>
.code-input {
  display: grid;
  gap: 8px;
  min-width: 0;
  margin: 0;
  padding: 12px;
  border: 1px solid var(--el-border-color);
  border-radius: 6px;
}

.code-input legend {
  padding: 0 4px;
  font-weight: 600;
}

.code-input p {
  margin: 0;
}

.code-input__file {
  display: grid;
  gap: 4px;
}

.code-input__file input {
  max-width: 100%;
}
</style>
