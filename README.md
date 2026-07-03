# Threat Hunting Playbook

## Problem
Hunts are easier to repeat when hypotheses, evidence, and ATT&CK mapping live in one executable playbook.

## Approach
The playbook encodes hunts as keywords and expected artifacts, then runs them against Atomic Red Team-style demo logs.

## Architecture
```mermaid
flowchart LR
    A[Demo data] --> B[Parser]
    B --> C[Heuristics and scoring]
    C --> D[HTML and JSON report]
    D --> E[Audit artifacts]
```

## How to Run
1. Create a virtual environment if desired.
2. Install dependencies with `pip install -r requirements.txt`.
3. Run `python app.py --html`.
4. Open the generated `output/threat-hunting-playbook-report.html` file.

## MITRE ATT&CK Mapping
T1059, T1083 (File and Directory Discovery), T1041 (Exfiltration Over C2 Channel)

## Results
The demo produces hunt hits, evidence snippets, and a concise story line for each hypothesis.

## Next Steps
Replace the synthetic data with SIEM exports and promote the hunt catalog into versioned YAML.
