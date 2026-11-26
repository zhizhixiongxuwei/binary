export type AlertField =
  | 'component.name' | 'component.version' | 'component.purl' | 'component.path'
  | 'license.id' | 'vulnerability.id' | 'vulnerability.cwe' | 'vulnerability.severity'

export type AlertRule = {
  op: 'all' | 'any' | 'not' | 'eq' | 'contains' | 'atLeast' | 'exists'
  field?: AlertField
  value?: string
  children?: AlertRule[]
}

export type AlertDefinition = { scope: 'task' | 'component'; rule: AlertRule }
export type AlertState = 'matched' | 'no_match' | 'insufficient_data'
export type AlertEvidence = { path?: string; name?: string; field?: AlertField; value?: string }
export type AlertEvaluation = { state: AlertState; evidence: AlertEvidence[]; matchRows: number }

export const alertFields: Record<AlertField, string> = {
  'component.name': '组件名称',
  'component.version': '组件版本',
  'component.purl': '组件 PURL',
  'component.path': '组件路径',
  'license.id': '许可证标识',
  'vulnerability.id': '漏洞编号',
  'vulnerability.cwe': 'CWE',
  'vulnerability.severity': '漏洞严重度',
}

export const alertStateLabels: Record<AlertState, string> = {
  matched: '命中',
  no_match: '未命中',
  insufficient_data: '数据不足',
}

export const newAlertRule = (): AlertRule => ({ op: 'eq', field: 'component.name', value: '' })
