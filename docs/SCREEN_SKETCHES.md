# Phase 0 screen sketches

These are content and interaction sketches for the three core screens. They are not final visual design.

## 1. Dashboard

```text
+------------------------------------------------------------------+
| Security Copilot                         [time range] [refresh]  |
+------------------------------------------------------------------+
| Critical  2 | High  5 | Medium 8 | Low 3                        |
+------------------------------------------------------------------+
| Risk trend over time                 | Top sources / hosts       |
| [line chart]                        | 203.0.113.56   3 alerts   |
|                                     | prod-web-01    2 alerts   |
+------------------------------------------------------------------+
| Recent alerts                                                     |
| Severity | Title | Risk | Status | Source | Created               |
+------------------------------------------------------------------+
```

Primary job: help the analyst choose the next alert to investigate. Counts and trend values must link to the filtered alert queue.

## 2. Alert queue

```text
+------------------------------------------------------------------+
| Alerts  [search........................] [filters] [sort]        |
+------------------------------------------------------------------+
| [ ] | Severity | Alert title | Type | Risk | Status | Updated    |
| [ ] | CRITICAL | SSH brute... | brute force | 94 | NEW | 10:50   |
| [ ] | HIGH     | Password...  | spraying    | 84 | NEW | 10:25   |
+------------------------------------------------------------------+
| [bulk status change]       No bulk destructive response actions  |
+------------------------------------------------------------------+
```

Primary job: filter and prioritize alerts. Selecting a row opens the investigation view; bulk operations are limited to status changes.

## 3. Alert investigation

```text
+------------------------------------------------------------------+
| <- Alerts   Multiple failed SSH logins       [NEW] [94/100]     |
|            [Mark investigating] [Assign] [Close]                 |
+------------------------------------------------------------------+
| Why this fired              | Entities                           |
| - 8 failed events           | Source IP 203.0.113.56             |
| - 7m 30s window             | Host prod-web-01                   |
| - admin/root targeted       | Users admin, root                  |
+------------------------------------------------------------------+
| Event timeline                                                    |
| 10:42  failed SSH ...                                            |
| 10:43  failed SSH ...                                            |
+------------------------------------------------------------------+
| AI assistance (verify before action)                              |
| Summary | Evidence | Impact | Confidence | Recommended actions  |
| Ask about this incident [question.........................] [Ask]|
+------------------------------------------------------------------+
| Simulated response     [Block IP — simulated]                    |
| Audit history: actor, time, action, target, reason, outcome       |
+------------------------------------------------------------------+
```

Primary job: understand the evidence, ask an incident-scoped question, and approve a simulated action. Every response action needs explicit confirmation and an audit entry.
