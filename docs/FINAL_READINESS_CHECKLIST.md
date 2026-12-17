# ContainerGuard — Final First Review Readiness Checklist

- [x] `master` (`e3834f6`) and frozen Phase I milestone (`b8f70f5`) preserved untouched
- [x] `gofmt`, `go vet ./...`, and `go test -v -race -count=1 ./...` pass across all 19 testable packages
- [x] `containerguard`, `containerguard-static`, `cg-web`, `cg-top`, and `cg-g4-verify` build cleanly
- [x] Dashboard (`cmd/cg-web`) displays Events, Alerts, Mitigations, Resources+PSI, Correlations, and Containment Decisions on `127.0.0.1` read-only
- [x] Self-contained `gate_g5_eval.py --dataset-dir` reproduces all G5 metrics from read-only SQLite DBs
- [x] Audit-only default preserved; real enforcement disabled
- [x] Known limitations (crash-surviving watchdog, live `bounded_enforce`, memory PSI, CPU/RSS overhead, sustained throughput) explicitly documented
