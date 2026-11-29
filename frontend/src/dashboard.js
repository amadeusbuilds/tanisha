export function filterAlerts(
  alerts,
  { search = '', severity = 'all', status = 'all' } = {},
) {
  const query = search.trim().toLowerCase()
  return alerts
    .filter((alert) => {
      const searchableValues = [
        alert.title,
        alert.attack_type,
        alert.id,
        ...(alert.source_ips || []),
        ...(alert.affected_users || []),
        ...(alert.affected_hosts || []),
      ]
      const matchesSearch = !query || searchableValues.some(
        (value) => value?.toLowerCase().includes(query),
      )
      const matchesSeverity = severity === 'all' || alert.severity === severity
      const matchesStatus = status === 'all' || alert.status === status
      return matchesSearch && matchesSeverity && matchesStatus
    })
    .sort((left, right) => right.risk_score - left.risk_score)
}
