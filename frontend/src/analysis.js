export const ANALYSIS_STATUS = Object.freeze({
  IDLE: 'idle',
  LOADING: 'loading',
  SUCCESS: 'success',
  UNAVAILABLE: 'unavailable',
  MALFORMED: 'malformed',
  NETWORK_ERROR: 'network-error',
  ERROR: 'error',
})

const CONFIDENCE_VALUES = new Set(['low', 'medium', 'high'])
const LIST_FIELDS = [
  'observed_evidence',
  'likely_impact',
  'recommended_actions',
  'missing_information',
  'questions_for_analyst',
]

export function createAnalysisState() {
  return {
    alertId: null,
    status: ANALYSIS_STATUS.IDLE,
    data: null,
    message: '',
  }
}

export function isAnalysisResponse(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false
  if (typeof payload.summary !== 'string' || !payload.summary.trim()) return false
  if (!CONFIDENCE_VALUES.has(payload.confidence)) return false
  if (typeof payload.provider !== 'string' || !/^[A-Za-z0-9_.-]+$/.test(payload.provider)) return false
  return LIST_FIELDS.every((field) => (
    Array.isArray(payload[field])
      && payload[field].length > 0
      && payload[field].every((item) => typeof item === 'string' && item.trim())
  ))
}

export function providerLabel(provider) {
  if (provider === 'deterministic_fallback') return 'Deterministic fallback · deterministic_fallback'
  return provider.replaceAll('_', ' ')
}

function taggedError(kind, message, status) {
  const error = new Error(message)
  error.kind = kind
  if (status !== undefined) error.status = status
  return error
}

export async function requestAlertAnalysis(fetchImpl, apiBaseUrl, alertId) {
  let response
  try {
    response = await fetchImpl(`${apiBaseUrl}/api/alerts/${alertId}/analyze`, {
      method: 'POST',
    })
  } catch (cause) {
    const error = taggedError(
      ANALYSIS_STATUS.NETWORK_ERROR,
      'The analysis service could not be reached.',
    )
    error.cause = cause
    throw error
  }

  const payload = await response.json().catch(() => null)
  const detail = payload?.detail
  if (!response.ok) {
    const message = detail?.message || `Analysis request failed (${response.status}).`
    if (response.status === 503 || detail?.code === 'ai_provider_unavailable') {
      throw taggedError(ANALYSIS_STATUS.UNAVAILABLE, message, response.status)
    }
    throw taggedError(ANALYSIS_STATUS.ERROR, message, response.status)
  }

  if (!isAnalysisResponse(payload)) {
    throw taggedError(
      ANALYSIS_STATUS.MALFORMED,
      'The analysis service returned an invalid response.',
      response.status,
    )
  }
  if (payload.provider === 'unavailable') {
    throw taggedError(
      ANALYSIS_STATUS.UNAVAILABLE,
      'The configured analysis provider is unavailable.',
      response.status,
    )
  }
  return payload
}

export function analysisFailureToState(error) {
  const status = Object.values(ANALYSIS_STATUS).includes(error?.kind)
    ? error.kind
    : ANALYSIS_STATUS.ERROR
  return {
    status,
    message: error?.message || 'The alert analysis could not be loaded.',
  }
}

export function analysisReducer(state, action) {
  if (action.type === 'reset') return createAnalysisState()
  if (action.type === 'start') {
    return {
      alertId: action.alertId,
      status: ANALYSIS_STATUS.LOADING,
      data: null,
      message: '',
    }
  }
  if (action.alertId && state.alertId && action.alertId !== state.alertId) return state
  if (action.type === 'success') {
    if (!isAnalysisResponse(action.data)) {
      return {
        ...state,
        status: ANALYSIS_STATUS.MALFORMED,
        data: null,
        message: 'The analysis service returned an invalid response.',
      }
    }
    return {
      ...state,
      status: action.data.provider === 'unavailable'
        ? ANALYSIS_STATUS.UNAVAILABLE
        : ANALYSIS_STATUS.SUCCESS,
      data: action.data.provider === 'unavailable' ? null : action.data,
      message: action.data.provider === 'unavailable'
        ? 'The configured analysis provider is unavailable.'
        : '',
    }
  }
  if (action.type === 'failure') {
    return {
      ...state,
      status: action.status,
      data: null,
      message: action.message,
    }
  }
  return state
}
