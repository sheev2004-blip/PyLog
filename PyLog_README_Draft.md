# PyLog --- Log Analysis Tool

PyLog is a modular Python command-line tool for parsing structured log
files, analyzing log activity, and detecting suspicious patterns through
rule-based alerts. It provides ingestion validation, statistical
analysis, threshold-based detection, and human-readable reports with
JSON and CSV export.

------------------------------------------------------------------------

## TL;DR

PyLog demonstrates:

-   Structured log ingestion and validation.
-   Statistical analysis of log levels and message frequency.
-   Rule-based anomaly detection with severity-classified alerts.
-   CLI reporting with JSON and CSV export.
-   A modular pipeline supported by automated pytest tests.

------------------------------------------------------------------------

## Why This Project Exists

PyLog was built to explore the design of a maintainable log-processing
pipeline, with an emphasis on:

-   Separation of concerns across ingestion, analysis, rule evaluation,
    and rendering.
-   Robust handling of blank and malformed input.
-   Deterministic analysis and report generation.
-   Automated testing of individual components and end-to-end behavior.
-   Command-line usability without relying on an external logging
    framework.

------------------------------------------------------------------------

## How to Run

Clone the repository and run the CLI from the project directory:

``` bash
git clone https://github.com/sheev2004-blip/PyLog.git
cd PyLog
python -m pylog.cli sample.log
```

Run the automated tests with:

``` bash
pytest
```

------------------------------------------------------------------------

## Example Workflow

The following example illustrates the pipeline from a structured log
file to a CLI report.

### Step 1: Run the tool

``` bash
python -m pylog.cli sample.log
```

### Step 2: Input data

PyLog processes a structured log file line by line:

``` text
2026-06-12 INFO Login successful
2026-06-12 ERROR Failed login
2026-06-12 WARNING Low disk space
```

### Step 3: Processing pipeline

The input moves through four stages:

-   **Ingestion:** Parses entries, validates their structure, and
    records ingestion diagnostics.
-   **Analysis:** Computes log-level counts and message frequencies.
-   **Rule engine:** Evaluates configured thresholds and identifies
    suspicious patterns.
-   **Rendering:** Produces a human-readable report or an export.

### Step 4: Example output

```{=html}
<details>
```
```{=html}
<summary>
```
Expand example output
```{=html}
</summary>
```
``` text
====================================
PyLog Analysis Report

Mode: default | verbose
====================================

File: sample.log

3 lines processed
3 valid lines
0 alert(s) | threshold = 3

Log Summary
------------------------------------
ERROR                1
WARNING              1
INFO                 1

Message Frequency
------------------------------------
Login successful     1
Failed login         1
Low disk space       1

Alerts
------------------------------------
No alerts detected

Ingestion Summary
------------------------------------
Ingestion: 3 lines (100% clean, 0 skipped)
```

```{=html}
</details>
```
*Example output is illustrative; exact formatting and values depend on
the input file and CLI options.*

------------------------------------------------------------------------

## Features

### Ingestion and Validation

-   Reads structured log files line by line.
-   Handles blank and malformed entries.
-   Identifies unknown log severity levels.
-   Tracks ingestion statistics, including total, valid, and skipped
    lines.
-   Records diagnostics for problematic entries.

### Log Analysis

-   Aggregates log counts by severity (`INFO`, `WARNING`, and `ERROR`).
-   Tracks message frequency.
-   Produces structured analysis results for downstream rule evaluation.

### Rule-Based Detection

-   Detects failed-login activity exceeding configured thresholds.
-   Identifies abnormal error volume relative to other log levels.
-   Detects unusually frequent repeated messages.
-   Generates severity-classified alerts (`HIGH` and `MEDIUM`).

### Command-Line Interface

-   Generates human-readable analysis reports.
-   Supports log filtering and verbosity controls.
-   Displays ingestion statistics, severity breakdowns, message
    frequency, and alerts.
-   Supports JSON and CSV report exports.

------------------------------------------------------------------------

## Architecture

``` mermaid
flowchart TD
    A[Log File] --> B[Ingestion]
    B --> C[Analysis]
    C --> D[Rule Engine]
    D --> E[CLI Rendering]

    B --> B1[Blank-line handling]
    B --> B2[Malformed-entry detection]
    B --> B3[Ingestion diagnostics]

    C --> C1[Log-level counts]
    C --> C2[Message frequency]

    D --> D1[Threshold-based rules]
    D --> D2[Severity-classified alerts]
```

------------------------------------------------------------------------

## Testing Strategy

PyLog includes automated tests using `pytest` covering:

-   Log ingestion and validation.
-   Analysis and statistical aggregation.
-   Rule evaluation and alert generation.
-   CLI rendering and report structure.
-   End-to-end pipeline behavior.

The tests include cases involving malformed entries, blank lines, and
unknown severity levels.

The test suite emphasizes:

-   Deterministic analysis results.
-   Consistent ingestion statistics.
-   Reliable behavior across individual pipeline components.
-   Integration between ingestion, analysis, rule evaluation, and
    rendering.

Run the tests from the repository root:

``` bash
pytest
```

------------------------------------------------------------------------

## Design Decisions

### Separation of Concerns

Each layer has a focused responsibility:

-   **Ingestion:** Parsing and validation.
-   **Analysis:** Statistical aggregation.
-   **Rules:** Detection and alert generation.
-   **Rendering:** Report formatting and output.

### Deterministic Pipeline

The pipeline is designed to produce structured, reproducible results
that are straightforward to test.

### Tradeoffs

-   **Batch processing instead of streaming:** Keeps the initial
    implementation straightforward and testable.
-   **Centralized pipeline function:** Coordinates the stages without
    introducing the complexity of separate services.
-   **Deterministic output:** Prioritizes predictable behavior and
    reliable testing.

------------------------------------------------------------------------

## Tech Stack

-   Python 3.10+
-   pytest
-   Command-line interface
-   Modular Python package structure

------------------------------------------------------------------------

## Status

**PyLog v1.1.1**

The project currently includes:

-   Structured log ingestion and validation.
-   Modular analysis, rule evaluation, and rendering.
-   CLI reporting and JSON/CSV export.
-   Automated tests for core components and pipeline behavior.

------------------------------------------------------------------------

## Future Improvements

Potential areas for further development include:

-   Streaming log ingestion for larger or continuously updated files.
-   Configuration-driven detection rules.
-   Additional export and report-formatting options.
-   A plugin-based rule system.
-   Performance optimization for large log files.

------------------------------------------------------------------------

## Acknowledgments

PyLog uses the `pytest` testing framework. See the project dependencies
and repository files for implementation details.
