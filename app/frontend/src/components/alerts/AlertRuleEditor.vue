<script setup lang="ts">
import { computed } from 'vue'
import { alertFields, newAlertRule, type AlertField, type AlertRule } from '@/api/alertCenter'

const props = withDefaults(defineProps<{ modelValue: AlertRule; depth?: number }>(), { depth: 1 })
const emit = defineEmits<{ 'update:modelValue': [rule: AlertRule] }>()
const groups = new Set<AlertRule['op']>(['all', 'any', 'not'])
const grouped = computed(() => groups.has(props.modelValue.op))
const children = computed(() => props.modelValue.children ?? [])
const operations: Record<AlertRule['op'], string> = {
  all: '全部满足（AND）', any: '任一满足（OR）', not: '取反（NOT）',
  eq: '等于', contains: '包含', atLeast: '严重度至少', exists: '有记录',
}
const severity: Record<string, string> = { info: '提示', low: '低', medium: '中', high: '高', critical: '严重' }

function changeOperation(op: AlertRule['op']): void {
  if (groups.has(op)) {
    const existing = grouped.value && children.value.length > 0 ? children.value : [newAlertRule()]
    emit('update:modelValue', { op, children: op === 'not' ? existing.slice(0, 1) : existing })
  } else if (op === 'atLeast') {
    emit('update:modelValue', { op, field: 'vulnerability.severity', value: 'high' })
  } else {
    const field = props.modelValue.field ?? 'component.name'
    emit('update:modelValue', op === 'exists' ? { op, field } : { op, field, value: props.modelValue.value ?? '' })
  }
}

function changeField(field: AlertField): void {
  emit('update:modelValue', { ...props.modelValue, field })
}

function changeChild(index: number, child: AlertRule): void {
  emit('update:modelValue', { ...props.modelValue, children: children.value.map((item, i) => i === index ? child : item) })
}

function removeChild(index: number): void {
  emit('update:modelValue', { ...props.modelValue, children: children.value.filter((_, i) => i !== index) })
}
</script>

<template>
  <div class="alert-rule">
    <div class="alert-rule__row">
      <el-select :model-value="modelValue.op" aria-label="规则运算符" @update:model-value="changeOperation">
        <el-option v-for="(label, op) in operations" :key="op" :value="op" :label="label" :disabled="depth >= 8 && groups.has(op)" />
      </el-select>
      <el-select v-if="!grouped" :model-value="modelValue.field" aria-label="字段" :disabled="modelValue.op === 'atLeast'"
        @update:model-value="changeField">
        <el-option v-for="(label, field) in alertFields" :key="field" :value="field" :label="label" />
      </el-select>
      <el-select v-if="modelValue.op === 'atLeast'" :model-value="modelValue.value" aria-label="最低严重度"
        @update:model-value="emit('update:modelValue', { ...modelValue, value: $event })">
        <el-option v-for="(label, level) in severity" :key="level" :value="level" :label="label" />
      </el-select>
      <el-input v-else-if="!grouped && modelValue.op !== 'exists'" :model-value="modelValue.value" aria-label="匹配值"
        placeholder="匹配值" maxlength="255" @update:model-value="emit('update:modelValue', { ...modelValue, value: $event })" />
    </div>
    <div v-if="grouped" class="alert-rule__children">
      <div v-for="(child, index) in children" :key="index" class="alert-rule__child">
        <AlertRuleEditor :model-value="child" :depth="depth + 1" @update:model-value="changeChild(index, $event)" />
        <el-button v-if="children.length > 1" text type="danger" @click="removeChild(index)">移除条件</el-button>
      </div>
      <el-button v-if="modelValue.op !== 'not' && children.length < 12" text
        @click="emit('update:modelValue', { ...modelValue, children: [...children, newAlertRule()] })">添加条件</el-button>
    </div>
  </div>
</template>

<style scoped>
.alert-rule { min-width: 0; display: grid; gap: 8px; }
.alert-rule__row { display: flex; flex-wrap: wrap; gap: 8px; }
.alert-rule__row > * { width: min(100%, 170px); }
.alert-rule__children { display: grid; gap: 10px; border-left: 2px solid var(--el-border-color); padding-left: 12px; }
.alert-rule__child { display: flex; flex-wrap: wrap; gap: 6px; align-items: start; }
</style>
