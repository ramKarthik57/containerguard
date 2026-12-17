package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	mobyclient "github.com/moby/moby/client"

	"cg-smoke-test/internal/collector"
	"cg-smoke-test/internal/container"
	"cg-smoke-test/internal/detection"
	"cg-smoke-test/internal/export"
	"cg-smoke-test/internal/lineage"
	"cg-smoke-test/internal/mitigation"
	"cg-smoke-test/internal/network"
	"cg-smoke-test/internal/pipeline"
	"cg-smoke-test/internal/policy"
	"cg-smoke-test/internal/session"
	"cg-smoke-test/internal/telemetry"
	"cg-smoke-test/internal/tui"
)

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

	// 6. Connect to Docker Engine
	dockerClient, err := mobyclient.New(mobyclient.FromEnv)
	if err != nil {
		log.Printf("[container] warning: connecting to Docker Engine: %v (operating in standalone cgroup mode)", err)
	} else {
		defer dockerClient.Close()
	}

	// 7. Initialize Container Resolver
	resolver := container.NewContainerResolver(dockerClient)
	resolver.Start(ctx)

	// 8. Initialize Attribution Pipeline
	pipelineCfg := pipeline.DefaultConfig()
	pipelineCfg.PendingTTL = activePolicy.Daemon.PendingTTL
	buffer := pipeline.NewAttributionBuffer(pipelineCfg, resolver, accounting)
	ingester := pipeline.NewIngester(buffer, accounting)
	go buffer.Run(ctx)

	// 9. Initialize Lineage Tracker and Detection Engine
	lineageTracker := lineage.NewLineageTracker(20000, 15*time.Minute)
	detectionEngine := detection.NewEngine(lineageTracker)
	detectionEngine.ConfigureFromPolicy(activePolicy)

	// Hook policy reloads dynamically while preserving startup audit lock
	registerPolicyReloadHook(policyMgr, detectionEngine, mitigEngine, auditLocked)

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
					lineageTracker.RecordExec(event)
					alerts := detectionEngine.Evaluate(event)
					for _, alert := range alerts {
						mitigRec := mitigEngine.Execute(alert)
						if mitigRec != nil {
							if err := exporter.ExportMitigation(mitigRec); err != nil {
								log.Printf("[export] error persisting mitigation %s during drain: %v", mitigRec.ID, err)
							}
						}
						if err := exporter.ExportAlert(alert); err != nil {
							log.Printf("[export] error persisting alert %s during drain: %v", alert.ID, err)
						}
					}
					if err := exporter.ExportEvent(event); err != nil {
						log.Printf("[export] error persisting event seq=%d during drain: %v", event.SeqNum, err)
						accounting.ProcessingFailures.Add(1)
					} else {
						accounting.EventsProcessed.Add(1)
					}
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

			// Record event in lineage tracker
			lineageTracker.RecordExec(event)

			// Phase II Context Enrichments: Session/TTY and Network Correlation
			sessInfo := sessionInspector.Inspect(event)
			if sessInfo.IsInteractive {
				event.CommTruncated = false // ensure flags carry through
			}
			netCorr := networkCorrelator.Correlate(event)

			// Record in live TUI if enabled
			if liveMon != nil {
				liveMon.RecordEvent(event)
			}

			// Evaluate deterministic detection rules
			alerts := detectionEngine.Evaluate(event)
			for _, alert := range alerts {
				// Enrich alert with network correlation if reverse shell or external socket detected
				if netCorr.PotentialReverseShell {
					alert.Description += fmt.Sprintf(" | Network Indicator: %s", netCorr.ReverseShellDetails)
					alert.MitreTechniques = append(alert.MitreTechniques, "T1059", "T1071")
				}

				if liveMon != nil {
					liveMon.RecordAlert(alert)
				} else {
					log.Printf("[ALERT] [%s] %s: %s (Container: %s, Exec: %s, Action: %s)",
						alert.Severity, alert.RuleID, alert.Title, event.ContainerName, event.Filename, alert.MitigationAction)
				}

				// Execute Active Runtime Containment (fail-closed / audit-safe)
				mitigRec := mitigEngine.Execute(alert)
				if mitigRec != nil {
					if liveMon != nil {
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

			// Format and emit telemetry record
			if liveMon == nil {
				fmt.Println(event.String())
			}
			if err := exporter.ExportEvent(event); err != nil {
				log.Printf("[export] error persisting event seq=%d: %v", event.SeqNum, err)
				accounting.ProcessingFailures.Add(1)
			} else {
				accounting.EventsProcessed.Add(1)
			}
		}
	}
}
