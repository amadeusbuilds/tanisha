$ErrorActionPreference = 'Stop'

$workspaceRoot = Split-Path -Parent $PSScriptRoot
$requiredPaths = @(
    (Join-Path $workspaceRoot 'contracts\security-event.schema.json'),
    (Join-Path $workspaceRoot 'contracts\alert.schema.json'),
    (Join-Path $workspaceRoot 'demo\expected_detections.json'),
    (Join-Path $workspaceRoot 'docs\SCREEN_SKETCHES.md')
)

foreach ($requiredPath in $requiredPaths) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required Phase 0 artifact is missing: $requiredPath"
    }
}

function Read-JsonFile {
    param([string] $JsonPath)

    try {
        return Get-Content -LiteralPath $JsonPath -Raw | ConvertFrom-Json
    }
    catch {
        throw "Invalid JSON in $JsonPath : $($_.Exception.Message)"
    }
}

$eventSchema = Read-JsonFile (Join-Path $workspaceRoot 'contracts\security-event.schema.json')
$alertSchema = Read-JsonFile (Join-Path $workspaceRoot 'contracts\alert.schema.json')
$manifest = Read-JsonFile (Join-Path $workspaceRoot 'demo\expected_detections.json')

if ($eventSchema.title -ne 'SecurityEvent') {
    throw 'The event contract title is not SecurityEvent.'
}
if ($alertSchema.title -ne 'Alert') {
    throw 'The alert contract title is not Alert.'
}
if ($manifest.schema_version -ne '1.0') {
    throw 'The Phase 0 fixture manifest must use schema version 1.0.'
}

$supportedSourceTypes = @('linux_auth', 'identity_provider', 'endpoint', 'cloud_audit')
$supportedEventTypes = @('ssh_login_failed', 'ssh_login_success', 'login_failed', 'login_success', 'privilege_change', 'process_start', 'malware_indicator')
$supportedAttackTypes = @('brute_force', 'password_spraying', 'impossible_travel', 'privilege_escalation', 'malware_execution')
$supportedSeverities = @('critical', 'high', 'medium', 'low')

$datasetFiles = @(Get-ChildItem -LiteralPath (Join-Path $workspaceRoot 'demo\datasets') -Filter '*.json' -File)
if ($datasetFiles.Count -ne 5) {
    throw "Expected five synthetic datasets, found $($datasetFiles.Count)."
}

$eventIdsByDataset = @{}
foreach ($datasetFile in $datasetFiles) {
    $datasetId = [System.IO.Path]::GetFileNameWithoutExtension($datasetFile.Name)
    $events = @(Read-JsonFile $datasetFile.FullName)
    if ($events.Count -eq 0) {
        throw "Dataset $datasetId is empty."
    }

    $eventIds = @{}
    foreach ($event in $events) {
        foreach ($requiredField in @('id', 'timestamp', 'source_type', 'event_type', 'raw_message')) {
            if ($event.PSObject.Properties.Name -notcontains $requiredField) {
                throw "Dataset $datasetId has an event missing $requiredField."
            }
        }
        if ($event.id -notmatch '^evt_[A-Za-z0-9_-]+$') {
            throw "Dataset $datasetId has an invalid event id: $($event.id)"
        }
        if ($eventIds.ContainsKey($event.id)) {
            throw "Dataset $datasetId repeats event id: $($event.id)"
        }
        $eventIds[$event.id] = $true
        try {
            [DateTimeOffset]::Parse($event.timestamp) | Out-Null
        }
        catch {
            throw "Dataset $datasetId has an invalid timestamp: $($event.timestamp)"
        }
        if ($supportedSourceTypes -notcontains $event.source_type) {
            throw "Dataset $datasetId has an unsupported source type: $($event.source_type)"
        }
        if ($supportedEventTypes -notcontains $event.event_type) {
            throw "Dataset $datasetId has an unsupported event type: $($event.event_type)"
        }
        if ([string]::IsNullOrWhiteSpace($event.raw_message)) {
            throw "Dataset $datasetId has an empty raw message."
        }
        if ($null -ne $event.success -and $event.success.GetType().Name -ne 'Boolean') {
            throw "Dataset $datasetId has a non-boolean success value."
        }
    }
    $eventIdsByDataset[$datasetId] = $eventIds
}

$expectedRecords = @($manifest.expected_detections)
if ($expectedRecords.Count -ne 5) {
    throw "Expected five detection records, found $($expectedRecords.Count)."
}

$seenDatasetIds = @{}
foreach ($detectionRecord in $expectedRecords) {
    $datasetId = $detectionRecord.dataset_id
    if (-not $eventIdsByDataset.ContainsKey($datasetId)) {
        throw "Expected detection references a missing dataset: $datasetId"
    }
    if ($seenDatasetIds.ContainsKey($datasetId)) {
        throw "Expected detections repeat dataset: $datasetId"
    }
    $seenDatasetIds[$datasetId] = $true

    $expectedAlert = $detectionRecord.expected_alert
    if ($supportedAttackTypes -notcontains $expectedAlert.attack_type) {
        throw "Dataset $datasetId has an unsupported attack type: $($expectedAlert.attack_type)"
    }
    if ($supportedSeverities -notcontains $expectedAlert.severity) {
        throw "Dataset $datasetId has an unsupported severity: $($expectedAlert.severity)"
    }
    if ([int]$expectedAlert.risk_score_target -lt 0 -or [int]$expectedAlert.risk_score_target -gt 100) {
        throw "Dataset $datasetId has a risk target outside 0-100."
    }
    foreach ($evidenceEventId in @($expectedAlert.evidence_event_ids)) {
        if (-not $eventIdsByDataset[$datasetId].ContainsKey($evidenceEventId)) {
            throw "Dataset $datasetId references evidence event $evidenceEventId that does not exist."
        }
    }
    if (@($expectedAlert.required_evidence).Count -eq 0) {
        throw "Dataset $datasetId has no required evidence statements."
    }
}

if ($seenDatasetIds.Count -ne $datasetFiles.Count) {
    throw 'Every dataset must have exactly one expected detection record.'
}

Write-Output "Phase 0 validation passed: $($datasetFiles.Count) datasets, $($expectedRecords.Count) expected detections, and both contracts are valid JSON."
