# Test Data for Rule Testing Engine

This directory contains sample test scenarios for validating detection rules.

## Directory Structure

```
test_data/
├── scenarios/              # Test scenario files
│   ├── ssh_brute_force.json
│   ├── credential_dumping.json
│   ├── powershell_download_execution.json
│   └── benign_admin_activity.json
└── README.md
```

## Scenario File Format

Each scenario is a JSON file with the following structure:

```json
{
  "scenario": {
    "id": "unique_scenario_id",
    "name": "Human Readable Name",
    "description": "What this scenario tests",
    "is_malicious": true,
    "mitre_technique": "T1110",
    "mitre_tactic": "Credential Access",
    "expected_rule_ids": ["rule-1", "rule-2"],
    "tags": ["tag1", "tag2"]
  },
  "events": [
    {
      "timestamp": "2024-01-24T00:00:00Z",
      "EventID": 4688,
      "EventType": "ProcessCreate",
      "Image": "C:\\path\\to\\process.exe",
      "CommandLine": "process.exe --args",
      "User": "DOMAIN\\user"
    }
  ]
}
```

## Scenario Fields

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | Unique identifier for the scenario |
| `name` | string | Human-readable name |
| `description` | string | What the scenario tests |
| `is_malicious` | boolean | `true` for attack scenarios, `false` for benign |
| `mitre_technique` | string | MITRE ATT&CK technique ID (e.g., T1110) |
| `mitre_tactic` | string | MITRE ATT&CK tactic name |
| `expected_rule_ids` | array | List of rule IDs that SHOULD trigger |
| `tags` | array | Tags for categorization |
| `events` | array | Log events to test against |

## Event Fields

Events should match the log format your rules expect. Common fields:

### Windows Events
- `EventID` - Windows Event ID (4688, 4624, etc.)
- `EventType` - ProcessCreate, Logon, NetworkConnection
- `Image` - Full path to executable
- `CommandLine` - Command line arguments
- `User` - Username
- `ParentImage` - Parent process path
- `ProcessId` / `ParentProcessId`

### Linux/SSH Events
- `EventType` - sshd, auditd, etc.
- `Status` - success, failed
- `User` - Username
- `SourceIP` / `DestinationIP`
- `ProcessName`
- `Message`

## Test Types

### Attack Scenarios (`is_malicious: true`)

Rules SHOULD trigger on these events. If a rule doesn't trigger when expected:
- **True Positive**: Rule triggered correctly
- **False Negative**: Rule failed to trigger (bad)

### Benign Scenarios (`is_malicious: false`)

Rules should NOT trigger on these events. Used to test for false positives:
- **True Negative**: Rule correctly didn't trigger
- **False Positive**: Rule incorrectly triggered (bad)

## Running Tests

```bash
# Test single rule
curl -X POST http://localhost:8000/api/v1/testing/run \
  -H "Content-Type: application/json" \
  -d '{
    "rule_id": "your-rule-id",
    "events": [...],
    "is_malicious": true
  }'

# Run all tests
curl -X POST http://localhost:8000/api/v1/testing/run-all \
  -H "Content-Type: application/json" \
  -d '{"scenarios_dir": "test_data/scenarios"}'

# List available scenarios
curl http://localhost:8000/api/v1/testing/scenarios?scenarios_dir=test_data/scenarios
```
