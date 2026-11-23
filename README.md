# Security Governance - Homework 3

Automated Threat Modeling

Sapienza University of Rome - Academic Year 2026/2027

## Project Description
This repository contains the implementation of Homework 3 for the Security Governance course. The analysis includes system modeling, STRIDE threat identification, vulnerability mapping, attack graph generation, risk assessment, and mitigation optimization.

## Project Structure
- data/: network configuration and vulnerability catalogues.
- script/: Python analysis scripts.
- test/: validation tests.
- output/: generated results and figures.
- report.pdf: final report.

## Installation
python3 -m pip install -r requirements.txt

## Execution
Run the scripts from the script/ directory. The main analysis scripts are LOADER.py, MODEL.py, DFD.py, REACHABILITY.py, STRIDE.py, MAPPER.py, CAPEC_MAP.py, ATTACK_MAP.py, HEATMAP.py, AG.py, RISK.py, MITIGATE.py, OPTIMIZE.py, and RESIDUAL_STRIDE.py.

## Limitations
The attack graph includes selected exploit transitions and assumptions. Results represent the modeled scenarios and do not imply the absence of other cybersecurity risks.
