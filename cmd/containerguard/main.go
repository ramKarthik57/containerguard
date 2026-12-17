package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	mobyclient "github.com/moby/moby/client"

	"cg-smoke-test/internal/collector"
	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/export"
	"cg-smoke-test/internal/k8s"
	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/network"
	"cg-smoke-test/internal/pipeline"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/resource"
	"cg-smoke-test/internal/session"
	"cg-smoke-test/internal/storage"
	"cg-smoke-test/internal/telemetry"
	"cg-smoke-test/internal/tui"
)

type dockerTargetAdapter struct {
	r *container.ContainerResolver
}

func (d dockerTargetAdapter) CanonicalContainers() []container.ContainerInfo {
	if d.r == nil {
		return nil
	}
	return d.r.ActiveContainers()
}

// loadAndValidatePolicy resolves startup policy config, applies CLI overrides, and enforces strict validation.
// Returns (policyMgr, effectiveConfig, auditLocked, error).
func loadAndValidatePolicy(
	configPath string,
	mitigationMode string,
	eventsLog string,
	alertsLog string,
	mitigationsLog string,
	ringbufSizeKB int,
	pendingTTL time.Duration,
) (*policy.Manager, *policy.Config, bool, error) {
	if mitigationMode != "" && mitigationMode != "audit" && mitigationMode != "enforce" {
		return nil, nil, false, fmt.Errorf("invalid -mode flag %q: must be 'audit' or 'enforce'", mitigationMode)
	}

	var policyMgr *policy.Manager
	var activePolicy *policy.Config
	if _, err := os.Stat(configPath); err == nil {
		mgr, err := policy.NewManager(configPath)
		if err != nil {
			return nil, nil, false, fmt.Errorf("invalid policy file %s: %w", configPath, err)
		}
		policyMgr = mgr
		cfgCopy := *mgr.Get()
		activePolicy = &cfgCopy
		log.Printf("[policy] Loaded configuration from %s (%d rules configured)", configPath, len(activePolicy.Rules))
	} else if configPath != "" && configPath != "configs/containerguard.yaml" {
		return nil, nil, false, fmt.Errorf("specified config file %s not accessible: %w", configPath, err)
	} else {
		log.Printf("[policy] Config %s not found; using conservative audit-only defaults", configPath)
		activePolicy = policy.DefaultConfig()
	}

	if mitigationMode != "" {
		activePolicy.Mitigation.Mode = mitigationMode
	}
	if eventsLog != "" {
		activePolicy.Export.JSONL.EventsLog = eventsLog
	}
	if alertsLog != "" {
		activePolicy.Export.JSONL.AlertsLog = alertsLog
	}
	if mitigationsLog != "" {
		activePolicy.Export.JSONL.MitigationsLog = mitigationsLog
	}
	if ringbufSizeKB != 16384 {
		activePolicy.Daemon.RingbufSizeKB = ringbufSizeKB
	}
	if pendingTTL != 2*time.Second {
		activePolicy.Daemon.PendingTTL = pendingTTL
	}

	if err := policy.Validate(activePolicy); err != nil {
		if policyMgr != nil {
			policyMgr.Close()
		}
		return nil, nil, false, fmt.Errorf("effective policy failed validation: %w", err)
	}

	// Lock audit-only operation across all subsequent SIGHUP reloads unless enforcement
	// was explicitly authorized at startup (activePolicy.Mitigation.Mode == "enforce").
	auditLocked := (activePolicy.Mitigation.Mode != "enforce")
	return policyMgr, activePolicy, auditLocked, nil
}

func registerPolicyReloadHook(
	policyMgr *policy.Manager,
	detectionEngine *detection.Engine,
	mitigEngine *mitigation.Engine,
	auditLocked bool,
) {
	if policyMgr == nil {
		return
	}
	policyMgr.OnReload(func(oldCfg, newCfg *policy.Config) {
		log.Printf("[policy] Hot-reloading active rules and containment parameters...")
		detectionEngine.ConfigureFromPolicy(newCfg)
		nextMitig := newCfg.Mitigation
		if auditLocked {
			nextMitig.Mode = "audit"
			log.Printf("[policy] Startup audit lock active: preserving mode=audit across reload")
		}
		mitigEngine.SetConfig(nextMitig)
	})
}

func prepareExclusiveResourcePaths(
	activePolicy *policy.Config,
	resourceFlag bool,
	resourceInterval time.Duration,
	runIDFlag string,
	runDirFlag string,
	resourcesLogFlag string,
	cgroupRootFlag string,
) (bool, error) {
	if resourceFlag {
		activePolicy.Resource.Enabled = true
	}
	if resourceInterval > 0 {
		activePolicy.Resource.Interval = resourceInterval
	}
	if runIDFlag != "" {
		activePolicy.Resource.RunID = runIDFlag
	}
	if cgroupRootFlag != "" {
		activePolicy.Resource.CgroupRoot = cgroupRootFlag
	} else if activePolicy.Resource.CgroupRoot == "" {
		activePolicy.Resource.CgroupRoot = "/sys/fs/cgroup"
	}
	if resourcesLogFlag != "" {
		activePolicy.Export.JSONL.ResourcesLog = resourcesLogFlag
	}

	if !activePolicy.Resource.Enabled {
		return false, nil
	}
	if err := policy.Validate(activePolicy); err != nil {
		return false, err
	}

	if activePolicy.Resource.RunID == "" {
		activePolicy.Resource.RunID = fmt.Sprintf("run_%s_%d", time.Now().UTC().Format("20060102T150405Z"), os.Getpid())
	}
	if err := storage.ValidateRunID(activePolicy.Resource.RunID); err != nil {
		return false, err
	}

	if runDirFlag != "" {
		outDir, err := storage.CreateExclusiveRunDir(runDirFlag, activePolicy.Resource.RunID)
		if err != nil {
			return false, err
		}
		activePolicy.Export.JSONL.EventsLog = filepath.Join(outDir, "exec_paths_events.jsonl")
		activePolicy.Export.JSONL.AlertsLog = filepath.Join(outDir, "exec_paths_alerts.jsonl")
		activePolicy.Export.JSONL.MitigationsLog = filepath.Join(outDir, "exec_paths_mitigations.jsonl")
		activePolicy.Export.JSONL.ResourcesLog = filepath.Join(outDir, "resource_samples.jsonl")
		if activePolicy.Export.SQLite.Enabled {
			activePolicy.Export.SQLite.Path = filepath.Join(outDir, fmt.Sprintf("containerguard_%s.db", activePolicy.Resource.RunID))
		}
		return true, nil
	}

	// Refuse accidental reuse of pre-existing resource JSONL or historical SQLite DBs on direct invocation
	if resLog := activePolicy.Export.JSONL.ResourcesLog; resLog != "" {
		if _, err := os.Stat(resLog); err == nil {
			return false, fmt.Errorf("resource JSONL path %s already exists: pass a fresh path, new -run-id with -run-dir, or clean target directory", resLog)
		}
	}
	if activePolicy.Export.SQLite.Enabled && activePolicy.Export.SQLite.Path != "" {
		if _, err := os.Stat(activePolicy.Export.SQLite.Path); err == nil {
			return false, fmt.Errorf("SQLite evidence database %s already exists: refusing to reuse historical DB for exclusive resource run %q (pass -run-dir or unique sqlite.path)", activePolicy.Export.SQLite.Path, activePolicy.Resource.RunID)
		}
	}
	return true, nil
}

func main() {
	bpfPath := flag.String("bpf", "bpf/execve_events.o", "Path to compiled eBPF ELF object")
	configPath := flag.String("config", "configs/containerguard.yaml", "Path to YAML policy configuration")
	metricsInterval := flag.Duration("metrics-interval", 5*time.Second, "Telemetry metrics reporting interval")
	eventsLog := flag.String("events-log", "", "Path to write JSON lines event stream (optional)")
	alertsLog := flag.String("alerts-log", "", "Path to write JSON lines alert stream (optional)")
	mitigationsLog := flag.String("mitigations-log", "", "Path to write JSON lines mitigation stream (optional)")
	pendingTTL := flag.Duration("pending-ttl", 2*time.Second, "Attribution buffer pending event TTL")
	ringbufSizeKB := flag.Int("ringbuf-size-kb", 16384, "eBPF Ring Buffer capacity in KiB (power of two * 4KB)")
	backpressurePauseSec := flag.Int("backpressure-pause-sec", 0, "Benchmark backpressure: pause reader startup for N seconds")
	backpressureDelayMS := flag.Int("backpressure-delay-ms", 0, "Benchmark backpressure: delay each sample read by N ms")
	enableTUI := flag.Bool("tui", false, "Enable live interactive terminal dashboard")
	mitigationMode := flag.String("mode", "", "Override mitigation mode ('audit' or 'enforce')")
	k8sEnabled := flag.Bool("k8s", false, "Enable Kubernetes pod, node, namespace, and explicit tenant attribution")
	k8sInCluster := flag.Bool("k8s-in-cluster", false, "Use in-cluster Kubernetes ServiceAccount credentials")
	k8sKubeconfig := flag.String("kubeconfig", "", "Path to kubeconfig file for Kubernetes discovery")
	k8sClusterName := flag.String("k8s-cluster-name", "", "Target kind/Kubernetes cluster name for external-cluster isolation")
	k8sNodeName := flag.String("k8s-node-name", "", "Local Kubernetes Node name (defaults to NODE_NAME env var if set)")
	k8sNodeScope := flag.Bool("k8s-node-cgroup-scope", false, "Filter foreign-node cgroups when running DaemonSet on a shared kernel")
	cgroupRoot := flag.String("cgroup-root", "", "Override cgroup v2 root directory (default /sys/fs/cgroup)")
	resourceEnabled := flag.Bool("resource", false, "Enable Gate G2 read-only cgroup v2 CPU/Memory/IO/PSI resource sampling")
	resourceInterval := flag.Duration("resource-interval", 0, "Override Gate G2 resource sampling interval [200ms..60s] (e.g. 1s)")
	runIDFlag := flag.String("run-id", "", "Unique experimental run ID for resource telemetry attribution")
	runDirFlag := flag.String("run-dir", "", "Optional base directory for exclusive per-run evidence subdirectories")
	resourcesLog := flag.String("resources-log", "", "Path to JSONL file for Gate G2 resource samples")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Println("=================================================================")
	log.Println(" ContainerGuard v2.0: Resilient eBPF Runtime Detection & Mitigation")
	log.Println("=================================================================")

	// 1. Initialize Policy Manager (fail-closed on invalid configuration)
	policyMgr, activePolicy, auditLocked, err := loadAndValidatePolicy(
		*configPath, *mitigationMode, *eventsLog, *alertsLog, *mitigationsLog, *ringbufSizeKB, *pendingTTL,
	)
	if err != nil {
		log.Fatalf("[policy] %v", err)
	}
	if policyMgr != nil {
		policyMgr.StartSignalReloader()
		defer policyMgr.Close()
	}

	// 1b. Enforce exclusive Gate G2 run paths & validation BEFORE opening any DB or JSONL sinks
	resActive, err := prepareExclusiveResourcePaths(
		activePolicy, *resourceEnabled, *resourceInterval, *runIDFlag, *runDirFlag, *resourcesLog, *cgroupRoot,
	)
	if err != nil {
		log.Fatalf("[resource] preflight initialization failed: %v", err)
	}

	// 2. Initialize Telemetry Accounting
	accounting := &telemetry.TelemetryAccounting{}

	// 3. Initialize Single-Writer Multi-Sink Exporter (JSONL, SQLite WAL, Prometheus metrics, Webhook)
	exporter, err := export.NewMultiSinkExporter(activePolicy.Export, accounting)
	if err != nil {
		log.Fatalf("[export] failed initializing multi-sink exporter: %v", err)
	}
	defer func() {
		if closeErr := exporter.Close(); closeErr != nil {
			log.Printf("[export] warning: closing exporter: %v", closeErr)
		}
	}()
	if err := exporter.StartPrometheusServer(ctx); err != nil {
		log.Printf("[export] warning: starting Prometheus exporter: %v", err)
	} else if activePolicy.Export.Prometheus.Enabled {
		log.Printf("[export] Prometheus metrics listening on %s%s",
			activePolicy.Export.Prometheus.ListenAddr, activePolicy.Export.Prometheus.Path)
	}

	// 4. Initialize Mitigation Engine (active containment remains disabled for current audit-only stage)
	mitigEngine := mitigation.NewEngine(activePolicy.Mitigation)
	log.Printf("[mitigation] Runtime engine initialized (effective_mode: %s, audit_lock: %v, active_containment_stage_enabled: %v, default_action: %s)",
		strings.ToUpper(activePolicy.Mitigation.Mode), auditLocked, mitigEngine.ActiveContainmentEnabled(), activePolicy.Mitigation.DefaultAction)

	// 5. Initialize Network Correlator & Session Inspector
	networkCorrelator := network.NewCorrelator()
	sessionInspector := session.NewInspector()

	// 6. Connect to Docker Engine only if socket is reachable (avoid reconnect spam inside containerd K8s pods)
	var dockerClient container.DockerEngineClient
	dockerSock := os.Getenv("DOCKER_HOST")
	if !*k8sInCluster || dockerSock != "" {
		if dc, err := mobyclient.New(mobyclient.FromEnv); err == nil {
			pingCtx, pingCancel := context.WithTimeout(ctx, 1*time.Second)
			if _, pErr := dc.Ping(pingCtx, mobyclient.PingOptions{}); pErr == nil {
				dockerClient = dc
				defer dc.Close()
			} else {
				_ = dc.Close()
				log.Printf("[container] Docker Engine unreachable (%v); operating in Kubernetes/cgroup mode", pErr)
			}
			pingCancel()
		}
	}

	// 7. Initialize Container / Kubernetes Hybrid Resolver
	var dockerResolver *container.ContainerResolver
	if dockerClient != nil {
		dockerResolver = container.NewContainerResolver(dockerClient)
		dockerResolver.Start(ctx)
	}

	kCfg := activePolicy.Kubernetes
	if *k8sEnabled || *k8sInCluster || *k8sKubeconfig != "" {
		kCfg.Enabled = true
	}
	if *k8sInCluster {
		kCfg.InCluster = true
	}
	if *k8sKubeconfig != "" {
		kCfg.KubeconfigPath = *k8sKubeconfig
	}
	if *k8sClusterName != "" {
		kCfg.ClusterName = *k8sClusterName
	}
	if *k8sNodeName != "" {
		kCfg.NodeName = *k8sNodeName
	} else if kCfg.NodeName == "" {
		kCfg.NodeName = os.Getenv("NODE_NAME")
	}
	if *k8sNodeScope {
		kCfg.NodeCgroupScope = true
	}
	if *cgroupRoot != "" {
		kCfg.CgroupRoot = *cgroupRoot
	}

	var activeResolver container.Resolver = dockerResolver
	if kCfg.Enabled {
		var kClient k8s.APIClient
		httpClient, kErr := k8s.NewClient(k8s.ClientConfig{
			InCluster:      kCfg.InCluster,
			KubeconfigPath: kCfg.KubeconfigPath,
			Timeout:        5 * time.Second,
		})
		if kErr != nil {
			log.Printf("[k8s] warning: Kubernetes API client unavailable (%v); pod metadata will fail closed as UNRESOLVED", kErr)
		} else {
			kClient = httpClient
		}

		resCfg := k8s.ResolverConfig{
			ClusterName:            kCfg.ClusterName,
			NodeName:               kCfg.NodeName,
			NodeCgroupScope:        kCfg.NodeCgroupScope,
			CgroupRoot:             kCfg.CgroupRoot,
			SyncInterval:           kCfg.SyncInterval,
			MetadataTTL:            kCfg.MetadataTTL,
			IgnoreExternalClusters: kCfg.IgnoreExternalClusters,
			ExcludedKindNodeIDs:    k8s.DetectExcludedKindNodes(ctx, dockerClient, kCfg.ClusterName),
			Tenant: k8s.TenantConfig{
				PodLabelKeys:          kCfg.TenantPodLabelKeys,
				NamespaceLabelKeys:    kCfg.TenantNSLabelKeys,
				NamespaceMap:          kCfg.TenantNamespaceMap,
				AllowPodLabelFallback: kCfg.AllowPodLabelFallback,
			},
		}
		kResolver := k8s.NewResolver(resCfg, kClient)
		kResolver.SetSelfCgroupInode(k8s.ReadSelfCgroupInode(kCfg.CgroupRoot))
		_ = kResolver.Start(ctx)
		sk := kResolver.SharedKernel()
		log.Printf("[k8s] Attribution enabled (cluster=%q, node=%q, node_scope=%v, excluded_external_nodes=%d, topology=%s)",
			kCfg.ClusterName, kCfg.NodeName, kCfg.NodeCgroupScope, len(resCfg.ExcludedKindNodeIDs), sk.Summary)
		activeResolver = k8s.NewHybridResolver(ctx, dockerResolver, kResolver)
	}

	// 8. Initialize Attribution Pipeline
	pipelineCfg := pipeline.DefaultConfig()
	pipelineCfg.PendingTTL = activePolicy.Daemon.PendingTTL
	buffer := pipeline.NewAttributionBuffer(pipelineCfg, activeResolver, accounting)
	ingester := pipeline.NewIngester(buffer, accounting)
	go buffer.Run(ctx)

	// 9. Initialize Lineage Tracker and Detection Engine
	lineageTracker := lineage.NewLineageTracker(20000, 15*time.Minute)
	detectionEngine := detection.NewEngine(lineageTracker)
	detectionEngine.ConfigureFromPolicy(activePolicy)

	// Hook policy reloads dynamically while preserving startup audit lock
	registerPolicyReloadHook(policyMgr, detectionEngine, mitigEngine, auditLocked)

	// 9b. Initialize Isolated Gate G2 Resource & PSI Sampler (decoupled from eBPF event pipeline)
	var stopResourceSampler func()
	if resActive {
		rCfg := activePolicy.Resource
		resLogPath := activePolicy.Export.JSONL.ResourcesLog
		var sqliteSink resource.SampleSink
		if sqlStore := exporter.SQLite(); sqlStore != nil {
			if hasRun, err := sqlStore.HasResourceRunID(rCfg.RunID); err == nil && hasRun {
				log.Fatalf("[resource] run_id %q already present in database", rCfg.RunID)
			}
			sqliteSink = sqlStore
		}
		resSink, err := resource.NewMultiSink(resLogPath, sqliteSink)
		if err != nil {
			log.Fatalf("[resource] initializing resource sink: %v", err)
		}

		var tp resource.TargetProvider
		if prov, ok := activeResolver.(resource.TargetProvider); ok {
			tp = prov
		} else if dockerResolver != nil {
			tp = dockerTargetAdapter{r: dockerResolver}
		}
		resSampler := resource.NewSampler(resource.SamplerConfig{
			Enabled:     true,
			RunID:       rCfg.RunID,
			ClusterName: kCfg.ClusterName,
			CgroupRoot:  rCfg.CgroupRoot,
			Interval:    rCfg.Interval,
			MaxSamples:  rCfg.MaxSamples,
			MaxDuration: rCfg.MaxDuration,
		}, tp, resSink)
		exporter.SetResourceMetricsProvider(resSampler)

		resCtx, resCancel := context.WithCancel(ctx)
		resDone := make(chan struct{})
		go func() {
			defer close(resDone)
			resSampler.Run(resCtx)
		}()
		log.Printf("[resource] Cgroup v2 resource & PSI sampler active (run_id=%s, interval=%s, max_samples=%d, max_duration=%s, jsonl=%q)",
			rCfg.RunID, rCfg.Interval, rCfg.MaxSamples, rCfg.MaxDuration, resLogPath)

		var stopOnce sync.Once
		stopResourceSampler = func() {
			stopOnce.Do(func() {
				resCancel()
				select {
				case <-resDone:
				case <-time.After(3 * time.Second):
					log.Printf("[resource] warning: resource sampler did not stop within shutdown timeout")
				}
				rAcc := resSampler.SnapshotAccounting()
				rJSON, _ := json.Marshal(rAcc)
				log.Printf("[resource] Final sampler accounting: %s", string(rJSON))
				if closeErr := resSink.Close(); closeErr != nil {
					log.Printf("[resource] warning: closing resource sink: %v", closeErr)
				}
			})
		}
		// LIFO defer runs BEFORE defer exporter.Close(), ensuring sampler stops cleanly before SQLite closes.
		defer stopResourceSampler()
	}
	_ = stopResourceSampler

	// 10. Initialize TUI Monitor
	var liveMon *tui.LiveMonitor
	if *enableTUI {
		liveMon = tui.NewLiveMonitor(os.Stdout)
	}

	// 11. Initialize and start eBPF Collector
	collectorCfg := collector.CollectorConfig{
		RingBufSizeKB:     activePolicy.Daemon.RingbufSizeKB,
		SimulatedPauseSec: *backpressurePauseSec,
		SimulatedDelayMS:  *backpressureDelayMS,
	}
	bpfCollector := collector.NewBPFCollectorWithConfig(*bpfPath, collectorCfg, ingester, accounting)
	if err := bpfCollector.Start(ctx); err != nil {
		log.Fatalf("Failed to start eBPF collector: %v", err)
	}
	defer bpfCollector.Close()

	// 12. Periodic Reporting Ticker
	go func() {
		ticker := time.NewTicker(*metricsInterval)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = bpfCollector.PollKernelMetrics()
				snap := accounting.Snapshot()
				if liveMon != nil {
					liveMon.Render(snap, mitigEngine.Mode())
				} else {
					metricsJSON, _ := json.Marshal(snap)
					log.Printf("[METRICS] %s", string(metricsJSON))
				}
			}
		}
	}()

	// 13. Dispatch and processing loop
	log.Println("[containerguard] Telemetry pipeline active. Awaiting container events...")

	processEvent := func(event *telemetry.SecurityEvent, duringDrain bool) {
		lineageTracker.RecordExec(event)

		sessInfo := sessionInspector.Inspect(event)
		if sessInfo.IsInteractive {
			event.CommTruncated = false
		}
		netCorr := networkCorrelator.Correlate(event)

		if liveMon != nil && !duringDrain {
			liveMon.RecordEvent(event)
		}

		alerts := detectionEngine.Evaluate(event)
		for _, alert := range alerts {
			if netCorr.PotentialReverseShell {
				alert.Description += fmt.Sprintf(" | Network Indicator: %s", netCorr.ReverseShellDetails)
				alert.MitreTechniques = append(alert.MitreTechniques, "T1059", "T1071")
			}

			if liveMon != nil && !duringDrain {
				liveMon.RecordAlert(alert)
			} else if !duringDrain {
				log.Printf("[ALERT] [%s] %s: %s (Container: %s, NS: %s, Pod: %s, Tenant: %s, Node: %s, Exec: %s, Action: %s)",
					alert.Severity, alert.RuleID, alert.Title, event.ContainerName, event.Namespace, event.PodName, event.Tenant, event.NodeName, event.Filename, alert.MitigationAction)
			}

			mitigRec := mitigEngine.Execute(alert)
			if mitigRec != nil {
				if liveMon != nil && !duringDrain {
					liveMon.RecordMitigation(mitigRec)
				}
				if err := exporter.ExportMitigation(mitigRec); err != nil {
					log.Printf("[export] error persisting mitigation %s: %v", mitigRec.ID, err)
				}
			}

			if err := exporter.ExportAlert(alert); err != nil {
				log.Printf("[export] error persisting alert %s: %v", alert.ID, err)
			}
		}

		if liveMon == nil && !duringDrain {
			fmt.Println(event.String())
		}
		if err := exporter.ExportEvent(event); err != nil {
			log.Printf("[export] error persisting event seq=%d: %v", event.SeqNum, err)
			accounting.ProcessingFailures.Add(1)
		} else {
			accounting.EventsProcessed.Add(1)
		}
	}

	outChan := buffer.Output()
	for {
		select {
		case <-ctx.Done():
			log.Println("[containerguard] Shutdown signal received, executing orderly producer shutdown and ring-buffer drain...")
			const drainTimeout = 3 * time.Second
			drainDone := make(chan error, 1)

			// Orderly drain pipeline concurrently while main loop drains outChan to prevent queue overflow:
			// 1. Detach eBPF producers and flush/drain BPF ring buffer into ingester/buffer
			// 2. Flush sequence gap tracker
			// 3. Flush pending attribution events and close outChan
			go func() {
				dErr := bpfCollector.StopAndDrain(drainTimeout)
				ingester.Flush()
				buffer.StopAndDrain(drainTimeout)
				drainDone <- dErr
			}()

			// Drain remaining events in outChan until closed or bounded deadline elapses
			drainDeadline := time.NewTimer(drainTimeout + time.Second)
			defer drainDeadline.Stop()
		drainLoop:
			for {
				select {
				case event, ok := <-outChan:
					if !ok {
						break drainLoop
					}
					processEvent(event, true)
				case <-drainDeadline.C:
					log.Println("[containerguard] Drain deadline elapsed during shutdown.")
					break drainLoop
				}
			}

			if dErr := <-drainDone; dErr != nil {
				log.Printf("[collector] warning during drain: %v", dErr)
			}

			// 4. Synchronously poll final kernel metrics from BPF maps after all producers stopped and drained
			if err := bpfCollector.PollKernelMetrics(); err != nil {
				log.Printf("[collector] warning: final kernel metrics poll: %v", err)
			}

			finalSnapshot := accounting.Snapshot()
			finalJSON, _ := json.MarshalIndent(finalSnapshot, "", "  ")
			fmt.Printf("\n=== FINAL TELEMETRY INTEGRITY ACCOUNTING REPORT ===\n%s\n", string(finalJSON))
			return

		case event, ok := <-outChan:
			if !ok {
				return
			}
			processEvent(event, false)
		}
	}
}
