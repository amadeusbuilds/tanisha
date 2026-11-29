import assert from 'node:assert/strict'
import test from 'node:test'

import { filterAlerts } from './dashboard.js'

const alerts = [
  {
    id: 'alrt_low',
    title: 'Password spraying detected',
    attack_type: 'password_spraying',
    severity: 'high',
    risk_score: 84,
    status: 'new',
    source_ips: ['198.51.100.77'],
    affected_users: ['alice@corp.example'],
    affected_hosts: ['idp-prod'],
  },
  {
    id: 'alrt_high',
    title: 'Multiple failed SSH logins detected',
    attack_type: 'brute_force',
    severity: 'critical',
    risk_score: 94,
    status: 'investigating',
    source_ips: ['203.0.113.56'],
    affected_users: ['admin'],
    affected_hosts: ['prod-web-01'],
  },
]

test('existing alert list behavior preserves risk sorting and filters', () => {
  assert.deepEqual(
    filterAlerts(alerts).map((alert) => alert.id),
    ['alrt_high', 'alrt_low'],
  )
  assert.deepEqual(
    filterAlerts(alerts, { search: 'prod-web-01' }).map((alert) => alert.id),
    ['alrt_high'],
  )
  assert.deepEqual(
    filterAlerts(alerts, { severity: 'high', status: 'new' }).map((alert) => alert.id),
    ['alrt_low'],
  )
})
