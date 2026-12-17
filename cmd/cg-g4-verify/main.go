package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"cg-smoke-test/internal/containment"
	"cg-smoke-test/internal/correlation"
	"cg-smoke-test/internal/storage"
)

type jsonlAndDBSink struct {
	db *storage.SQLiteStorage
	f  *os.File
}

func (s *jsonlAndDBSink) WriteContainmentAction(rec *containment.ContainmentRecord) error {
	if err := s.db.WriteContainmentAction(rec); err != nil {
		return err
	}
	b, _ := json.Marshal(rec)
	_, err := s.f.Write(append(b, '\n'))
	return err
}

func main() {
	runID := flag.String("run-id", "", "Run ID")
	dbPath := flag.String("db", "", "SQLite DB path")
	jsonlPath := flag.String("jsonl", "", "JSONL path")
	cid := flag.String("cid", "", "Container ID")
	cgRel := flag.String("cg-rel", "", "Relative cgroup path")
	cgIno := flag.Uint64("cg-ino", 0, "Cgroup inode")
	flag.Parse()

	db, err := storage.NewSQLiteStorage(*dbPath)
	if err != nil {
		panic(err)
	}
	defer db.Close()
	f, err := os.OpenFile(*jsonlPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		panic(err)
	}
	defer f.Close()

	sink := &jsonlAndDBSink{db: db, f: f}
	act := &containment.CgroupV2Actuator{CgroupRoot: "/sys/fs/cgroup"}

	corr := &correlation.CorrelationRecord{
		CorrelationID:             *runID + "-corr-000001",
		RunID:                     *runID,
		Classification:            correlation.ClassPotentialResourceContention,
		Confidence:                correlation.ConfidenceHigh,
		HeuristicImpactIndex:      0.882,
		WindowState:               correlation.WindowFinalized,
		RecoveryStatus:            correlation.RecoveryObserved,
		SourceHypothesis:          "demand_expander",
		TargetAttributionEligible: true,
		SourcePrecedesAffected:    true,
		SharedNode:                true,
		SharedAxes:                []string{"cpu", "cpu_psi"},
		Source: correlation.WorkloadRef{
			ContainerID:           *cid,
			ContainerName:         "cg-tenant-alpha/g4-disposable-noisy/noisy",
			PodName:               "g4-disposable-noisy",
			Namespace:             "cg-tenant-alpha",
			Tenant:                "alpha-corp",
			TenantSource:          "admin_namespace_map:cg-tenant-alpha",
			AttributionConfidence: "exact",
		},
	}

	dryMgr := containment.NewManager(containment.Policy{
		Mode:                  containment.ModeDryRun,
		Enabled:               true,
		RunID:                 *runID + "-dry",
		AllowedWorkloads:      []string{"g4-disposable-"},
		MinImpactIndex:        0.55,
		ActionTTL:             4 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
	}, act, nil, sink)
	dryRec := dryMgr.Execute(corr, *cgRel, *cgIno)
	fmt.Printf("DRY_RUN: status=%s orig_cpu_max=%q\n", dryRec.Status, dryRec.OriginalSnapshot.CPUMaxRaw)

	enfMgr := containment.NewManager(containment.Policy{
		Mode:                  containment.ModeBoundedEnforce,
		Enabled:               true,
		OperatorApproved:      true,
		RunID:                 *runID,
		AllowedWorkloads:      []string{"g4-disposable-"},
		MinImpactIndex:        0.55,
		ActionTTL:             4 * time.Second,
		Cooldown:              10 * time.Second,
		CPUThrottleQuotaUSec:  10000,
		CPUThrottlePeriodUSec: 100000,
	}, act, nil, sink)
	actRec := enfMgr.Execute(corr, *cgRel, *cgIno)
	duringBytes, _ := os.ReadFile(filepath.Join("/sys/fs/cgroup", filepath.FromSlash(*cgRel), "cpu.max"))
	fmt.Printf("ENFORCED: status=%s proposed=%q live_during=%q\n", actRec.Status, actRec.ProposedCPUMax, string(duringBytes))

	time.Sleep(4200 * time.Millisecond)
	rbs := enfMgr.ExpireAndRollback()
	afterBytes, _ := os.ReadFile(filepath.Join("/sys/fs/cgroup", filepath.FromSlash(*cgRel), "cpu.max"))
	fmt.Printf("ROLLED_BACK: count=%d status=%s restored=%q live_after=%q\n", len(rbs), rbs[0].Status, rbs[0].RestoredSnapshot.CPUMaxRaw, string(afterBytes))
}
