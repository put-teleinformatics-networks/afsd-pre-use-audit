# AFSD pre-use audit

**What a Correct Label Can Still Hide: A Pre-Use Audit of the AirForce Security Dataset (AFSD) for Evil Twin Detection**

Piotr Augustyniak · Poznan University of Technology, Poland

ORCID: [0009-0005-7726-3399](https://orcid.org/0009-0005-7726-3399) · Report DOI: [10.5281/zenodo.25764794](https://doi.org/10.5281/zenodo.25764794)

Scientific and administrative supervision: Piotr Zwierzykowski, professor at Poznan University of Technology.

This repository contains the reproducibility artifacts for the technical report, version 1.0. The audit evaluates the selection and labelling of the distributed AFSD Train and Test files and the generalisation of simple rules and random forests beyond that selected pool. It is not a new detector or a redistribution of the dataset.

## Reproduce

Obtain the three original CSV files from IEEE DataPort, DOI [10.21227/be84-2h35](https://doi.org/10.21227/be84-2h35). Use the exact environment specified in [requirements.txt](requirements.txt) and Python 3.14.3. In an activated environment:

```sh
python -m pip install -r requirements.txt
python run_all.py --data-dir /path/to/AFSD --output-dir afsd_results_v1.0
```

Alternatively, the complete numerical regression was independently verified with Python 3.12.16 and the versions in [requirements-verified.txt](requirements-verified.txt):

```sh
python -m pip install -r requirements-verified.txt
python run_all.py --environment verified --data-dir /path/to/AFSD --output-dir afsd_results_v1.0
```

The runner checks all input sizes, SHA-256 digests and the selected software version profile, executes the three original audit workflows with pseudonymised output, then compares every result against the archived, pseudonymised numerical references in `results/`. An existing output directory is never overwritten. The CSV files are not changed.

The original software environment was not independently rerun. The verified profile reproduced all three archived results without differences.

See [REPRODUCIBILITY.md](REPRODUCIBILITY.md) for scope, assumptions and validation details. The report source is in [report/AFSD_Audit_v1.0.md](report/AFSD_Audit_v1.0.md). The report and the associated reproducibility package are identified by the report DOI above.

## Licensing

Code and tests: [Apache-2.0](LICENSE-CODE). Report, documentation and derived results: [CC BY 4.0](LICENSE-DOCUMENTATION). The underlying dataset is excluded and remains subject to its own terms.
