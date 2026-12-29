# Reproducibility

## Inputs and provenance

AFSD, IEEE DataPort, DOI 10.21227/be84-2h35, downloaded on 18 June 2026.

| File | Bytes | SHA-256 |
|---|---:|---|
| AirForce_Dataset.csv | 129205018 | 17A0102AB9D26851C8ED54225ED562668412E50DE8835F2CA6AAECFFB544996C |
| AirForceTrain.csv | 9935900 | 885592E4A54BB037C86281FFD02114377E3CD027A69F4787AA3595333470F012 |
| AirForceTest.csv | 9897489 | 6E9FFC92D918416336CACF0900CAD223E5B08593C974DAB36603887FA885AE65 |

## Workflows

| Script | Output | Report coverage |
|---|---|---|
| afsd_audit_v2.py | afsd_v2.json | Join by frame number; label contingencies; Train/Test overlap |
| afsd_audit_v3.py | afsd_v3.json | Selection, template, rules, random forest, subtype and temporal structure |
| afsd_rf_seeds.py | afsd_rf_seeds.json | Finding 6, two feature variants over ten seeds |

The evaluation universe is constituted by records satisfying the existing subtype 5/8 and non-missing Privacy predicates. Treating the unlabelled portion as benign is an explicit assumption, not independently established ground truth. The legacy JSON key V2_without_5_separating_fields is maintained for comparison; it denotes the removal of five fields, one of which (the radio-measurement bit) is not individually separating.

## SSID handling

The three target names are recovered from the original join (one Train-only, one Test-only and one shared), with the original report aliases SSID-A, SSID-B and EvilTwin. Discovering these names from the join does not independently establish a selection mechanism; the completeness comparison still checks all records with those names against the labelled records.

The six originally monitored SSIDs are resolved by unique, recorded per-network frame counts: the full CSV count for v2 output and the unlabelled evaluation-universe count for v3 and RF. Any ambiguous mapping fails. Calculations, including SSID byte lengths, use the actual input names. Only output keys are replaced. Other-NNN is a file-local pseudonym, not a cross-file identifier. This reduces direct exposure of names but does not anonymise the dataset or protect against re-identification by matching counts.

## Reference outputs and regression

The three JSON files in results/ are transformations of the original saved audit results, with SSID keys replaced and all other fields preserved. They are **archived references, not a new execution**. The runner compares complete structures; integers exactly and finite floating-point values with absolute tolerance 1e-10 and zero relative tolerance. Missing or extra keys and all other differences fail. Input hashes and the exact software versions for the selected profile are checked before running. A separate output directory receives the new results and validation.json. A failed/interrupted execution cannot establish PASS. No additional Seed 9 experiment is required or included.

## Independent validation (29 December 2026)

All three original CSV files matched the recorded size and SHA-256. The full set of archived results was independently reproduced in Linux with Python 3.12.16, pandas 2.2.3, NumPy 2.3.5 and scikit-learn 1.8.0. The evidence is in `results/validation.json`.

A portability issue in v2 was isolated: pandas 2.2 converted missing SSIDs to the literal string `nan` under the original cast, displacing one entry in each of two top-30 SSID tables. All common raw SSID counts were unchanged. The v2 script now explicitly uses the nullable string dtype for SSID casts, so missing values remain missing. This restores both archived tables, including their original numerical values, without modifying any classification rule, model or labelled-record count. No numerical changes to the archive were needed.

The `reported` profile retains the original environment from the report; `verified` selects the independently tested core versions. Neither profile silently ignores an environment mismatch. The reported historical environment has not been independently rerun. Numerical reproducibility was confirmed in the verified environment; this does not assert bitwise equivalence of individual model predictions across environments.
