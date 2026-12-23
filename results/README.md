# Generated Reproduction Results

This directory is populated by `repro/run_all.sh`. Generated outputs are ignored
except this file and the retained abort profile CSV:

- `env.txt`: anonymous host, ISA, toolchain, and binary hash summary
- `raw/<group>/`: raw stdout/stderr logs and JSON outputs per experiment group
- `csv/*.csv`: structured CSV tables matching the schemas in `repro/expected/`
- `tex/`: generated LaTeX table/figure fragments and macro definitions
- `paper-results.tex` and `paper-results.pdf`: standalone summary tables and figures
- `check_report.md`: automated comparison against `repro/expected/*.csv`

`csv/abort_profile.csv` is a retained loopback measurement of the induced
abort tests at ML-KEM-768. Regenerate it with:

```sh
python3 repro/run_aborts.py
```

The command runs each fault and its recovery with fresh real preprocessing.
`build/tdec_real --abort-profile --paramset 768 --circuit-dir build/online_circuits`
emits the underlying JSON. `--abort-case NAME` selects one case.

Stages identify the check that rejects the deviation. Byte counts include
completed application-payload sends during preprocessing and the failing
online slot, including the release ciphertext when sent. They exclude TCP/IP
headers, requester-originated inputs, and the test controller's failure-class
reports. Each server's counter is captured when its protocol execution stops;
a server that finishes F3 before its peer detects a failure retains its done
result. For a fatal Beaver MAC check, the snapshot is taken after native MAC
tag exchange immediately before comparison. The abort interval begins at the
actual mutation, including any subsequent preprocessing work for table faults.
Requester rejection tests check the return code and absence of an accepted
key; they do not empirically estimate the cryptographic forgery probability.

CTest runs `real_abort_profile_512` with `--quick`. Its online checks branch
independent test worlds from two fully checked preprocessing fixtures. Each
world starts with unused slots and independent durable logs/counters, tests
replay and instance disposal, then uses the second fixture as its fresh
recovery instance. No branch observes another branch's transcript. The O2,
beta-table, and server-requester faults use separate full preprocessing even
in quick mode. This fixture optimization is confined to the test driver;
production execution must never clone or reuse preprocessing material. Quick
JSON reports `fixture_branches: true` and is not used for the retained CSV.
