# ContainerGuard — Self-Contained Reproduction Guide

## 1. Build & Run Full Race Test Suite
```bash
gofmt -l internal/ cmd/
go vet ./...
go test -v -race -count=1 ./...
./scripts/build.sh
go build -o build/bin/cg-web ./cmd/cg-web
```

## 2. Reproduce Gate G5 Read-Only Evaluation
From the repository root (or extracted `ContainerGuard_Final_Review_Verification_Package.zip` directory):
```bash
python3 scripts/gate_g5_eval.py --dataset-dir docs/evidence
```
(When running inside the extracted verification ZIP, pass `--dataset-dir evidence`.)
