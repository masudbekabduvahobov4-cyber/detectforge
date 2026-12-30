# DetectForge

Detection-as-Code platform: detection rules live in Git, each carries its own positive and negative test cases, and CI rejects a rule that breaks.

```mermaid
flowchart LR
  L[auth / web / Windows logs] --> P[Parsers] --> E[Rule engine]
  R[JSON rules + tests] --> E
  E --> D[(SQLite)] --> W[Dashboard + JSON API]
  R --> CI[GitHub Actions]
```

## Features
- Threshold, distinct-count and sequence detections over a sliding window
- 6 rules mapped to MITRE ATT&CK
- Python standard library only

## Quick start
```bash
python -m detectforge validate   # test the rules
python -m detectforge scan       # analyze samples/
python -m detectforge coverage   # ATT&CK table
python -m detectforge serve      # http://127.0.0.1:8000
```

Docker: `docker build -t detectforge . && docker run -p 127.0.0.1:8000:8000 detectforge`

## Limitations
Batch processing of log files (no live streaming), no dashboard authentication, syslog year defaults to 2026. Sample data is synthetic and uses documentation or private IP ranges.
