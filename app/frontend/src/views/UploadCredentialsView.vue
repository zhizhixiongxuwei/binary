<script setup lang="ts">
import { onMounted, ref, shallowRef } from 'vue'

import { requestLiveJSON } from '@/api/live/client'
import PageHeader from '@/components/common/PageHeader.vue'
import { formatDateTime } from '@/utils/formatters'

type Credential = {
  id: string
  name: string
  createdAt: string
  expiresAt: string
  revokedAt?: string
}

const items = shallowRef<Credential[]>([])
const name = ref('')
const expiryDays = ref<number | undefined>(30)
const token = ref('')
const loading = ref(false)
const creating = ref(false)
const revoking = ref('')
const errorMessage = ref('')
const copied = ref(false)

async function load(): Promise<void> {
  loading.value = true
  try {
    const result = await requestLiveJSON<{ items: Credential[] }>('/upload-credentials')
    items.value = result.items
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '读取上传凭据失败。'
  } finally {
    loading.value = false
  }
}

async function create(): Promise<void> {
  if (!name.value.trim() || creating.value) return
  creating.value = true
  errorMessage.value = ''
  try {
    const result = await requestLiveJSON<{ token: string }>('/upload-credentials', {
      method: 'POST', body: JSON.stringify({ name: name.value, expiryDays: expiryDays.value }),
    })
    token.value = result.token
    copied.value = false
    name.value = ''
    await load()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '创建凭据失败。'
  } finally {
    creating.value = false
  }
}

async function revoke(id: string): Promise<void> {
  revoking.value = id
  errorMessage.value = ''
  try {
    await requestLiveJSON('/upload-credentials/' + encodeURIComponent(id), { method: 'DELETE' })
    token.value = ''
    await load()
  } catch (error) {
    errorMessage.value = error instanceof Error ? error.message : '撤销凭据失败。'
  } finally {
    revoking.value = ''
  }
}

function credentialState(item: Credential): string {
  if (item.revokedAt) return '已撤销'
  return Date.parse(item.expiresAt) <= Date.now() ? '已到期' : '有效'
}

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(token.value)
    copied.value = true
  } catch {
    errorMessage.value = '请在凭据字段中手动复制。'
  }
}

onMounted(() => void load())
</script>

<template>
  <div class="page-view">
    <PageHeader title="自动上传" description="为 CLI 或 CI 创建仅用于上传和查询任务状态的凭据。" />
    <section class="surface-panel credentials-panel">
      <h2>创建上传凭据</h2>
      <form class="credential-form" @submit.prevent="create">
        <label>
          名称
          <el-input v-model="name" maxlength="120" placeholder="例如固件构建流水线" />
        </label>
        <label>
          有效期（天）
          <el-input-number v-model="expiryDays" :min="1" :max="90" />
        </label>
        <el-button type="primary" native-type="submit" :disabled="!name.trim()" :loading="creating">创建凭据</el-button>
      </form>
      <div v-if="token" class="credential-secret">
        <p>凭据只显示一次。将其保存为 CI 密钥 <code>BINARYSCAN_UPLOAD_TOKEN</code>。</p>
        <el-input :model-value="token" readonly aria-label="新上传凭据" />
        <div class="credential-actions">
          <el-button @click="copy">{{ copied ? '已复制' : '复制' }}</el-button>
          <el-button text @click="token = ''">隐藏</el-button>
        </div>
      </div>
      <p v-if="errorMessage" class="credential-error" role="alert">{{ errorMessage }}</p>
    </section>

    <section class="surface-panel credentials-panel">
      <h2>上传凭据</h2>
      <el-table v-loading="loading" :data="items" empty-text="暂无凭据">
        <el-table-column prop="name" label="名称" min-width="150" />
        <el-table-column label="状态" width="100">
          <template #default="{ row }">{{ credentialState(row) }}</template>
        </el-table-column>
        <el-table-column label="到期时间" min-width="154">
          <template #default="{ row }">{{ formatDateTime(row.expiresAt) }}</template>
        </el-table-column>
        <el-table-column label="操作" width="110">
          <template #default="{ row }">
            <el-popconfirm v-if="credentialState(row) === '有效'" title="撤销后，使用该凭据的上传会被拒绝。"
              confirm-button-text="撤销" cancel-button-text="取消" @confirm="revoke(row.id)">
              <template #reference>
                <el-button text type="danger" :loading="revoking === row.id">撤销</el-button>
              </template>
            </el-popconfirm>
          </template>
        </el-table-column>
      </el-table>
    </section>
  </div>
</template>

<style scoped>
.credentials-panel {
  display: grid;
  gap: 16px;
  padding: 20px;
  margin-bottom: 16px;
}
.credentials-panel h2 { margin: 0; font-size: 16px; }
.credential-form, .credential-actions { display: flex; align-items: end; flex-wrap: wrap; gap: 12px; }
.credential-form label, .credential-secret { display: grid; gap: 6px; }
.credential-secret p, .credential-error { margin: 0; }
.credential-error { color: var(--el-color-danger); }
</style>
