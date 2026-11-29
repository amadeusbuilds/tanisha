import assert from 'node:assert/strict'
import test from 'node:test'

import {
  ANALYSIS_STATUS,
  analysisFailureToState,
  analysisReducer,
  createAnalysisState,
  providerLabel,
  requestAlertAnalysis,
} from './analysis.js'

const validAnalysis = {
  summary: 'The activity is consistent with an SSH brute-force attack.',
  confidence: 'high',
  observed_evidence: ['evt_ssh_001: failed SSH login'],
  likely_impact: ['The targeted account may be at risk.'],
  recommended_actions: ['Review successful logins.'],
  missing_information: ['Source reputation is unavailable.'],
  questions_for_analyst: ['Did any login succeed?'],
  provider: 'deterministic_fallback',
}

function response(payload, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    json: async () => payload,
  }
}

test('opening an alert starts analysis in a loading state', () => {
  const state = analysisReducer(createAnalysisState(), {
    type: 'start',
    alertId: 'alrt_001',
  })

  assert.equal(state.status, ANALYSIS_STATUS.LOADING)
  assert.equal(state.alertId, 'alrt_001')
  assert.equal(state.data, null)
})

test('successful deterministic fallback analysis is accepted and displayable', async () => {
  const data = await requestAlertAnalysis(
    async () => response(validAnalysis),
    'http://127.0.0.1:8010',
    'alrt_001',
  )
  const loading = analysisReducer(createAnalysisState(), {
    type: 'start',
    alertId: 'alrt_001',
  })
  const state = analysisReducer(loading, {
    type: 'success',
    alertId: 'alrt_001',
    data,
  })

  assert.equal(state.status, ANALYSIS_STATUS.SUCCESS)
  assert.equal(state.data.provider, 'deterministic_fallback')
  assert.equal(
    providerLabel(state.data.provider),
    'Deterministic fallback · deterministic_fallback',
  )
})

test('provider unavailable response becomes an unavailable state', async () => {
  await assert.rejects(
    requestAlertAnalysis(
      async () => response({ detail: { code: 'ai_provider_unavailable', message: 'Provider unavailable.' } }, 503),
      'http://127.0.0.1:8010',
      'alrt_001',
    ),
    (error) => {
      assert.equal(error.kind, ANALYSIS_STATUS.UNAVAILABLE)
      return true
    },
  )

  const failure = analysisFailureToState({
    kind: ANALYSIS_STATUS.UNAVAILABLE,
    message: 'Provider unavailable.',
  })
  assert.equal(failure.status, ANALYSIS_STATUS.UNAVAILABLE)
})

test('malformed analysis response is rejected without rendering partial data', async () => {
  await assert.rejects(
    requestAlertAnalysis(
      async () => response({ summary: 'partial response' }),
      'http://127.0.0.1:8010',
      'alrt_001',
    ),
    (error) => {
      assert.equal(error.kind, ANALYSIS_STATUS.MALFORMED)
      return true
    },
  )

  const state = analysisReducer(
    { ...createAnalysisState(), alertId: 'alrt_001', status: ANALYSIS_STATUS.LOADING },
    {
      type: 'failure',
      alertId: 'alrt_001',
      ...analysisFailureToState({
        kind: ANALYSIS_STATUS.MALFORMED,
        message: 'The analysis service returned an invalid response.',
      }),
    },
  )
  assert.equal(state.status, ANALYSIS_STATUS.MALFORMED)
  assert.equal(state.data, null)
})

test('network failure becomes a retryable network-error state', async () => {
  await assert.rejects(
    requestAlertAnalysis(
      async () => { throw new TypeError('offline') },
      'http://127.0.0.1:8010',
      'alrt_001',
    ),
    (error) => {
      assert.equal(error.kind, ANALYSIS_STATUS.NETWORK_ERROR)
      return true
    },
  )

  assert.equal(
    analysisFailureToState({ kind: ANALYSIS_STATUS.NETWORK_ERROR }).status,
    ANALYSIS_STATUS.NETWORK_ERROR,
  )
})

test('retry can recover after a failed analysis request', async () => {
  let attempts = 0
  const retryingFetch = async () => {
    attempts += 1
    if (attempts === 1) throw new TypeError('offline')
    return response(validAnalysis)
  }

  await assert.rejects(requestAlertAnalysis(retryingFetch, 'http://127.0.0.1:8010', 'alrt_001'))
  const data = await requestAlertAnalysis(retryingFetch, 'http://127.0.0.1:8010', 'alrt_001')

  assert.equal(attempts, 2)
  assert.equal(data.provider, 'deterministic_fallback')
})

test('closing the investigation resets the analysis state', () => {
  const state = analysisReducer(
    {
      alertId: 'alrt_001',
      status: ANALYSIS_STATUS.SUCCESS,
      data: validAnalysis,
      message: '',
    },
    { type: 'reset' },
  )

  assert.deepEqual(state, createAnalysisState())
})
