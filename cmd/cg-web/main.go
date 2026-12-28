package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

const (
	disposablePrefix = "cg-lab-"
	disposableLabel  = "containerguard.disposable=true"
)

// Config holds runtime settings for the cg-web server.
type Config struct {
	BindAddr         string
	Port             int
	EnableControls   bool
	AdminToken       string
	MetricsURL       string
	DBPath           string
	ConfigPath       string
	RootDir          string
	ResourceInterval time.Duration
}

type Server struct {
	cfg                 Config
	mu                  sync.RWMutex
	db                  *sql.DB
	clients             map[chan []byte]bool
	clientMu            sync.Mutex
	lastScrape          map[string]float64
	lastStatus          []byte
	simSem              chan struct{}
	hasK8sCols          bool
	hasResourceTable    bool
	hasCorrelationTable bool
}

type StatusResponse struct {
	DaemonRunning   bool               `json:"daemon_running"`
	KernelVersion   string             `json:"kernel_version"`
	Metrics         map[string]float64 `json:"metrics"`
	InvariantValid  bool               `json:"invariant_valid"`
	ProofText       string             `json:"proof_text"`
	Containers      []ContainerInfo    `json:"containers"`
	ReadOnly        bool               `json:"read_only"`
	ControlsEnabled bool               `json:"controls_enabled"`
	DaemonCtrlState string             `json:"daemon_controls"`
	BindAddr        string             `json:"bind_addr"`
	DBPath          string             `json:"db_path"`
	DemoMode        string             `json:"demo_mode"`
	LiveTelemetry   bool               `json:"live_telemetry"`
	LastUpdated     string             `json:"last_updated"`
}

type ContainerInfo struct {
	ID      string `json:"id"`
	Names   string `json:"names"`
	Image   string `json:"image"`
	Status  string `json:"status"`
	State   string `json:"state"`
	Running bool   `json:"running"`
}

type SimulationRequest struct {
	Type        string `json:"type"` // "writable_exec", "breakout", "shell_ingress", "benign"
	ContainerID string `json:"container_id,omitempty"`
}

type ObservedAlert struct {
	ID        string `json:"id"`
	RuleID    string `json:"rule_id"`
	Severity  string `json:"severity"`
	Action    string `json:"action"`
	Timestamp string `json:"timestamp"`
}

type ObservedMitigation struct {
	ID          string `json:"id"`
	AlertID     string `json:"alert_id"`
	RuleID      string `json:"rule_id"`
	ActionTaken string `json:"action_taken"`
	Mode        string `json:"mode"`
	Success     bool   `json:"success"`
	Message     string `json:"message"`
	Timestamp   string `json:"timestamp"`
}

type SimulationResponse struct {
	Success               bool                 `json:"success"`
	TargetName            string               `json:"target_name"`
	TargetContainerID     string               `json:"target_container_id"`
	WindowStartUTC        string               `json:"window_start_utc"`
	ActivityDetected      bool                 `json:"activity_detected"`
	RecommendedActions    []string             `json:"recommended_actions"`
	ExecutedMitigations   []ObservedMitigation `json:"executed_mitigations"`
	ContainmentSucceeded  bool                 `json:"containment_succeeded"`
	RuleTriggered         string               `json:"rule_triggered"`
	ContainerRunningAfter bool                 `json:"container_running_after"`
	ObservedAlerts        []ObservedAlert      `json:"observed_alerts"`
	ObservedMitigations   []ObservedMitigation `json:"observed_mitigations"`
	Output                string               `json:"output"`
	DurationMs            int64                `json:"duration_ms"`
	Timestamp             string               `json:"timestamp"`
}

// isLoopbackHost returns true only for verified loopback hostnames/IPs.
func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateServerConfig enforces loopback-only binding and token protection when controls are enabled.
func ValidateServerConfig(cfg Config) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return fmt.Errorf("invalid listen port %d", cfg.Port)
	}
	if strings.TrimSpace(cfg.BindAddr) == "" {
		return fmt.Errorf("bind address cannot be empty")
	}
	if !isLoopbackHost(cfg.BindAddr) {
		return fmt.Errorf("non-local bind address %q is disabled; only loopback addresses (127.0.0.1, ::1, localhost) are permitted", cfg.BindAddr)
	}
	if cfg.EnableControls && len(strings.TrimSpace(cfg.AdminToken)) < 16 {
		return fmt.Errorf("enabled simulation controls require an explicit -admin-token or CG_WEB_ADMIN_TOKEN (>= 16 chars)")
	}
	return nil
}

func randomHexSuffix(numBytes int) string {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}

func resolvePath(absRoot, p string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(absRoot, p)
}

// isDisposableLabContainer checks whether a user-supplied container name/ID is explicitly allowlisted.
func isDisposableLabContainer(name string) bool {
	clean := strings.TrimSpace(name)
	return strings.HasPrefix(clean, disposablePrefix) && len(clean) > len(disposablePrefix) && !strings.ContainsAny(clean, " /\\;|&$`")
}

func main() {
	bindAddr := flag.String("bind", "127.0.0.1", "HTTP listen IP/host (loopback only)")
	port := flag.Int("port", 8080, "Web dashboard HTTP listen port")
	enableControls := flag.Bool("enable-controls", false, "Enable disposable lab simulation endpoint (read-only by default; requires -admin-token or CG_WEB_ADMIN_TOKEN)")
	adminToken := flag.String("admin-token", os.Getenv("CG_WEB_ADMIN_TOKEN"), "Operator bearer/header token for simulation controls (never logged)")
	metricsURL := flag.String("metrics-url", "http://127.0.0.1:9115/metrics", "ContainerGuard Prometheus metrics endpoint")
	dbPath := flag.String("db", "docs/evidence/containerguard_evidence.db", "SQLite evidence database path")
	configPath := flag.String("config", "configs/containerguard.yaml", "YAML policy configuration path")
	rootDir := flag.String("root", ".", "Project root directory")
	flag.Parse()

	absRoot, err := filepath.Abs(*rootDir)
	if err != nil {
		log.Fatalf("Failed to resolve root dir: %v", err)
	}

	mURL := strings.Replace(*metricsURL, "localhost", "127.0.0.1", 1)

	cfg := Config{
		BindAddr:       *bindAddr,
		Port:           *port,
		EnableControls: *enableControls,
		AdminToken:     strings.TrimSpace(*adminToken),
		MetricsURL:     mURL,
		DBPath:         resolvePath(absRoot, *dbPath),
		ConfigPath:     resolvePath(absRoot, *configPath),
		RootDir:        absRoot,
	}

	if err := ValidateServerConfig(cfg); err != nil {
		log.Fatalf("[cg-web] Invalid server configuration: %v", err)
	}

	srv := NewServer(cfg)
	srv.initDB()

	// Background scraper & SSE broadcaster (observation only; never auto-spawns or signals daemons)
	go srv.broadcastLoop()

	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	log.Printf("[cg-web] Listening on http://%s (read_only=%v, controls_enabled=%v, daemon_controls=disabled)", addr, !cfg.EnableControls, cfg.EnableControls)
	log.Printf("[cg-web] Prometheus endpoint: %s", cfg.MetricsURL)
	log.Printf("[cg-web] SQLite Database: %s", cfg.DBPath)

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	if err := httpServer.ListenAndServe(); err != nil {
		log.Fatalf("Server exited: %v", err)
	}
}

// NewServer constructs a configured Server instance.
func NewServer(cfg Config) *Server {
	return &Server{
		cfg:        cfg,
		clients:    make(map[chan []byte]bool),
		lastScrape: make(map[string]float64),
		simSem:     make(chan struct{}, 1),
	}
}

// Handler builds the HTTP router with security middleware applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/status", s.handleStatus)
	mux.HandleFunc("/api/events", s.handleEvents)
	mux.HandleFunc("/api/alerts", s.handleAlerts)
	mux.HandleFunc("/api/mitigations", s.handleMitigations)
	mux.HandleFunc("/api/resources", s.handleResources)
	mux.HandleFunc("/api/correlations", s.handleCorrelations)
	mux.HandleFunc("/api/containment", s.handleContainment)
	mux.HandleFunc("/api/stream", s.handleSSE)
	mux.HandleFunc("/api/query", s.handleSQLQuery)
	mux.HandleFunc("/api/action/simulate", s.requireOperatorAuth(s.handleSimulate))
	mux.HandleFunc("/api/action/hot-reload", s.handleDisabledDaemonControl)
	mux.HandleFunc("/api/action/daemon", s.handleDisabledDaemonControl)
	return mux
}

func (s *Server) extractToken(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-CG-Token")); tok != "" {
		return tok
	}
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (s *Server) validToken(provided string) bool {
	if s.cfg.AdminToken == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.cfg.AdminToken)) == 1
}

func (s *Server) validSameOrigin(r *http.Request) bool {
	secFetch := strings.TrimSpace(strings.ToLower(r.Header.Get("Sec-Fetch-Site")))
	if secFetch != "" && secFetch != "same-origin" && secFetch != "none" {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	return isLoopbackHost(u.Hostname())
}

// requireOperatorAuth enforces read-only gating, CSRF origin verification, and token auth on simulation actions.
func (s *Server) requireOperatorAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.cfg.EnableControls {
			http.Error(w, "Forbidden: web console is in read-only mode (enable simulations with -enable-controls)", http.StatusForbidden)
			return
		}
		if !s.validSameOrigin(r) {
			http.Error(w, "Forbidden: cross-origin request rejected by CSRF guard", http.StatusForbidden)
			return
		}
		if !s.validToken(s.extractToken(r)) {
			http.Error(w, "Unauthorized: valid X-CG-Token or Authorization Bearer token required", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

// handleDisabledDaemonControl disables unverified daemon PID stop/reload actions for Gate G0.
func (s *Server) handleDisabledDaemonControl(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "Forbidden: daemon stop/reload controls via web console are disabled pending verified process authentication", http.StatusForbidden)
}

func (s *Server) initDB() {
	if _, err := os.Stat(s.cfg.DBPath); err == nil {
		db, err := sql.Open("sqlite", s.cfg.DBPath+"?mode=ro&_journal=WAL")
		if err == nil {
			s.db = db
			s.hasK8sCols = s.detectK8sColumns(db)
			s.hasResourceTable = s.detectTableExists(db, "resource_samples")
			s.hasCorrelationTable = s.detectTableExists(db, "correlations")
			log.Printf("[cg-web] Opened SQLite database in read-only WAL mode: %s (k8s_schema=%v, resource_table=%v, corr_table=%v)", s.cfg.DBPath, s.hasK8sCols, s.hasResourceTable, s.hasCorrelationTable)
		}
	}
}

func (s *Server) detectTableExists(db *sql.DB, tableName string) bool {
	var name string
	err := db.QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name = ?", tableName).Scan(&name)
	return err == nil && name == tableName
}

func (s *Server) detectK8sColumns(db *sql.DB) bool {
	rows, err := db.Query("PRAGMA table_info(events)")
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt any
		var pk int
		if scanErr := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); scanErr == nil {
			if strings.EqualFold(name, "pod_uid") {
				return true
			}
		}
	}
	return false
}

func (s *Server) scrapeMetrics() map[string]float64 {
	metrics := make(map[string]float64)
	client := http.Client{Timeout: 1 * time.Second}
	resp, err := client.Get(s.cfg.MetricsURL)
	if err != nil {
		return metrics
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return metrics
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 2 {
			name := parts[0]
			val, err := strconv.ParseFloat(parts[1], 64)
			if err == nil {
				metrics[name] = val
			}
		}
	}

	s.mu.Lock()
	s.lastScrape = metrics
	s.mu.Unlock()
	return metrics
}

func (s *Server) getContainers() []ContainerInfo {
	var list []ContainerInfo
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "ps", "-a", "--format", "{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.State}}").Output()
	if err != nil {
		return list
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) >= 5 {
			list = append(list, ContainerInfo{
				ID:      f[0],
				Names:   f[1],
				Image:   f[2],
				Status:  f[3],
				State:   f[4],
				Running: strings.ToLower(f[4]) == "running",
			})
		}
	}
	return list
}

func (s *Server) buildStatusSnapshot() StatusResponse {
	demoMode := "live"
	if strings.Contains(s.cfg.DBPath, "gate_g") || strings.Contains(s.cfg.DBPath, "g4_run_") || strings.Contains(s.cfg.DBPath, "g3_run_") || strings.Contains(s.cfg.DBPath, "g2_run_") {
		demoMode = "historical"
	}
	metrics := make(map[string]float64)
	if demoMode != "historical" {
		metrics = s.scrapeMetrics()
	}
	containers := s.getContainers()
	kernelOut, _ := exec.Command("uname", "-r").Output()

	hooks := metrics["containerguard_hook_calls_total"]
	submits := metrics["containerguard_ringbuf_submitted_total"]
	drops := metrics["containerguard_ringbuf_reserve_drops_total"]
	invSat := len(metrics) > 0 && metrics["containerguard_loss_invariant_satisfied"] == 1

	proof := fmt.Sprintf("%.0f (Hooks) = %.0f (Submissions) + %.0f (Drops)", hooks, submits, drops)
	if demoMode == "historical" {
		proof = "N/A — Historical Playback"
		invSat = false
	}

	return StatusResponse{
		DaemonRunning:   len(metrics) > 0,
		KernelVersion:   strings.TrimSpace(string(kernelOut)),
		Metrics:         metrics,
		InvariantValid:  invSat,
		ProofText:       proof,
		Containers:      containers,
		ReadOnly:        !s.cfg.EnableControls,
		ControlsEnabled: s.cfg.EnableControls,
		DaemonCtrlState: "disabled",
		BindAddr:        s.cfg.BindAddr,
		DBPath:          s.cfg.DBPath,
		DemoMode:        demoMode,
		LiveTelemetry:   len(metrics) > 0,
		LastUpdated:     time.Now().UTC().Format("15:04:05 UTC"),
	}
}

func (s *Server) broadcastLoop() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if s.db == nil {
			s.initDB()
		}
		status := s.buildStatusSnapshot()
		payload, _ := json.Marshal(status)
		s.mu.Lock()
		s.lastStatus = payload
		s.mu.Unlock()

		s.clientMu.Lock()
		for ch := range s.clients {
			select {
			case ch <- payload:
			default:
			}
		}
		s.clientMu.Unlock()
	}
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := make(chan []byte, 10)
	s.clientMu.Lock()
	s.clients[ch] = true
	s.clientMu.Unlock()

	defer func() {
		s.clientMu.Lock()
		delete(s.clients, ch)
		s.clientMu.Unlock()
	}()

	notify := r.Context().Done()
	for {
		select {
		case <-notify:
			return
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			flusher.Flush()
		}
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	s.mu.RLock()
	cached := s.lastStatus
	s.mu.RUnlock()

	if len(cached) > 0 {
		_, _ = w.Write(cached)
		return
	}

	status := s.buildStatusSnapshot()
	payload, _ := json.Marshal(status)
	s.mu.Lock()
	s.lastStatus = payload
	s.mu.Unlock()
	_, _ = w.Write(payload)
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	limit := 50
	if l := r.URL.Query().Get("limit"); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed > 0 && parsed <= 100 {
			limit = parsed
		}
	}

	if s.db != nil {
		query := `SELECT seq_num, timestamp_ns, captured_at, tgid, comm, filename, container_id, container_name, state FROM events ORDER BY seq_num DESC LIMIT ?`
		if s.hasK8sCols {
			query = `SELECT seq_num, timestamp_ns, captured_at, tgid, comm, filename, container_id, container_name, state, runtime, node_name, namespace, pod_name, pod_uid, tenant, attribution_confidence FROM events ORDER BY seq_num DESC LIMIT ?`
		}
		rows, err := s.db.Query(query, limit)
		if err == nil {
			defer rows.Close()
			var events []map[string]interface{}
			for rows.Next() {
				var seq, ts int64
				var capturedAt, comm, filename, cid, cname, stateStr string
				var rtName, nodeName, nsName, podName, podUID, tenant, confidence string
				var tgid uint32
				if s.hasK8sCols {
					_ = rows.Scan(&seq, &ts, &capturedAt, &tgid, &comm, &filename, &cid, &cname, &stateStr, &rtName, &nodeName, &nsName, &podName, &podUID, &tenant, &confidence)
				} else {
					_ = rows.Scan(&seq, &ts, &capturedAt, &tgid, &comm, &filename, &cid, &cname, &stateStr)
				}
				events = append(events, map[string]interface{}{
					"id":                     seq,
					"seq_num":                seq,
					"timestamp_ns":           ts,
					"captured_at":            capturedAt,
					"pid":                    tgid,
					"tgid":                   tgid,
					"comm":                   comm,
					"filename":               filename,
					"container_id":           cid,
					"container_name":         cname,
					"attribution_state":      stateStr,
					"runtime":                rtName,
					"node_name":              nodeName,
					"namespace":              nsName,
					"pod_name":               podName,
					"pod_uid":                podUID,
					"tenant":                 tenant,
					"attribution_confidence": confidence,
				})
			}
			_ = json.NewEncoder(w).Encode(events)
			return
		}
	}

	eventsFile := filepath.Join(s.cfg.RootDir, "docs/evidence/exec_paths_events.jsonl")
	data, err := os.ReadFile(eventsFile)
	if err != nil {
		_ = json.NewEncoder(w).Encode([]interface{}{})
		return
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var events []interface{}
	start := len(lines) - limit
	if start < 0 {
		start = 0
	}
	for i := len(lines) - 1; i >= start; i-- {
		var item interface{}
		if err := json.Unmarshal([]byte(lines[i]), &item); err == nil {
			events = append(events, item)
		}
	}
	_ = json.NewEncoder(w).Encode(events)
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.db != nil {
		query := `SELECT id, seq_num, rule_id, title, severity, action, container_id, container_name, timestamp FROM alerts ORDER BY seq_num DESC LIMIT 50`
		if s.hasK8sCols {
			query = `SELECT id, seq_num, rule_id, title, severity, action, container_id, container_name, runtime, node_name, namespace, pod_name, pod_uid, tenant, timestamp FROM alerts ORDER BY seq_num DESC LIMIT 50`
		}
		rows, err := s.db.Query(query)
		if err == nil {
			defer rows.Close()
			var alerts []map[string]interface{}
			for rows.Next() {
				var id, ruleID, title, severity, action, cid, cname, ts string
				var rtName, nodeName, nsName, podName, podUID, tenant string
				var seq int64
				if s.hasK8sCols {
					_ = rows.Scan(&id, &seq, &ruleID, &title, &severity, &action, &cid, &cname, &rtName, &nodeName, &nsName, &podName, &podUID, &tenant, &ts)
				} else {
					_ = rows.Scan(&id, &seq, &ruleID, &title, &severity, &action, &cid, &cname, &ts)
				}
				alerts = append(alerts, map[string]interface{}{
					"id":             id,
					"seq_num":        seq,
					"rule_id":        ruleID,
					"title":          title,
					"severity":       severity,
					"action":         action,
					"container_id":   cid,
					"container_name": cname,
					"runtime":        rtName,
					"node_name":      nodeName,
					"namespace":      nsName,
					"pod_name":       podName,
					"pod_uid":        podUID,
					"tenant":         tenant,
					"timestamp":      ts,
				})
			}
			_ = json.NewEncoder(w).Encode(alerts)
			return
		}
	}

	alertsFile := filepath.Join(s.cfg.RootDir, "docs/evidence/exec_paths_alerts.jsonl")
	data, err := os.ReadFile(alertsFile)
	if err != nil {
		_ = json.NewEncoder(w).Encode([]interface{}{})
		return
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var alerts []interface{}
	for i := len(lines) - 1; i >= 0 && len(alerts) < 50; i-- {
		var item interface{}
		if err := json.Unmarshal([]byte(lines[i]), &item); err == nil {
			alerts = append(alerts, item)
		}
	}
	_ = json.NewEncoder(w).Encode(alerts)
}

func (s *Server) handleMitigations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if s.db != nil {
		query := `SELECT id, alert_id, rule_id, action_taken, mode, container_id, container_name, tgid, success, message, timestamp FROM mitigations ORDER BY rowid DESC LIMIT 50`
		if s.hasK8sCols {
			query = `SELECT id, alert_id, rule_id, action_taken, mode, container_id, container_name, node_name, namespace, pod_name, tenant, tgid, success, message, timestamp FROM mitigations ORDER BY rowid DESC LIMIT 50`
		}
		rows, err := s.db.Query(query)
		if err == nil {
			defer rows.Close()
			var mitigations []map[string]interface{}
			for rows.Next() {
				var id, alertID, ruleID, actionTaken, mode, cid, cname, message, ts string
				var nodeName, nsName, podName, tenant string
				var tgid uint32
				var success int
				if s.hasK8sCols {
					_ = rows.Scan(&id, &alertID, &ruleID, &actionTaken, &mode, &cid, &cname, &nodeName, &nsName, &podName, &tenant, &tgid, &success, &message, &ts)
				} else {
					_ = rows.Scan(&id, &alertID, &ruleID, &actionTaken, &mode, &cid, &cname, &tgid, &success, &message, &ts)
				}
				mitigations = append(mitigations, map[string]interface{}{
					"id":             id,
					"alert_id":       alertID,
					"rule_id":        ruleID,
					"action_taken":   actionTaken,
					"mode":           mode,
					"container_id":   cid,
					"container_name": cname,
					"node_name":      nodeName,
					"namespace":      nsName,
					"pod_name":       podName,
					"tenant":         tenant,
					"tgid":           tgid,
					"success":        success == 1,
					"message":        message,
					"timestamp":      ts,
				})
			}
			_ = json.NewEncoder(w).Encode(mitigations)
			return
		}
	}

	mitigFile := filepath.Join(s.cfg.RootDir, "docs/evidence/exec_paths_mitigations.jsonl")
	data, err := os.ReadFile(mitigFile)
	if err != nil {
		_ = json.NewEncoder(w).Encode([]interface{}{})
		return
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var mitigations []interface{}
	for i := len(lines) - 1; i >= 0 && len(mitigations) < 50; i-- {
		var item interface{}
		if err := json.Unmarshal([]byte(lines[i]), &item); err == nil {
			mitigations = append(mitigations, item)
		}
	}
	_ = json.NewEncoder(w).Encode(mitigations)
}

func parseRFC3339Time(ts string) (time.Time, bool) {
	if t, err := time.Parse(time.RFC3339Nano, ts); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// queryObservedForContainerID retrieves ONLY alerts and mitigation records matching
// the immutable Docker container ID and strictly within the current simulation time window.
func (s *Server) queryObservedForContainerID(containerID string, windowStart time.Time) ([]ObservedAlert, []ObservedMitigation) {
	var alerts []ObservedAlert
	var mitigs []ObservedMitigation
	if s.db == nil || strings.TrimSpace(containerID) == "" {
		return alerts, mitigs
	}

	matchedAlertIDs := make(map[string]bool)

	aRows, err := s.db.Query(
		`SELECT id, rule_id, severity, action, timestamp FROM alerts WHERE container_id = ? ORDER BY seq_num DESC LIMIT 50`,
		containerID,
	)
	if err == nil {
		defer aRows.Close()
		for aRows.Next() {
			var a ObservedAlert
			_ = aRows.Scan(&a.ID, &a.RuleID, &a.Severity, &a.Action, &a.Timestamp)
			parsed, ok := parseRFC3339Time(a.Timestamp)
			if ok && !parsed.Before(windowStart) {
				alerts = append(alerts, a)
				matchedAlertIDs[a.ID] = true
			}
		}
	}

	mRows, err := s.db.Query(
		`SELECT id, alert_id, rule_id, action_taken, mode, success, message, timestamp FROM mitigations WHERE container_id = ? ORDER BY rowid DESC LIMIT 50`,
		containerID,
	)
	if err == nil {
		defer mRows.Close()
		for mRows.Next() {
			var m ObservedMitigation
			var succ int
			_ = mRows.Scan(&m.ID, &m.AlertID, &m.RuleID, &m.ActionTaken, &m.Mode, &succ, &m.Message, &m.Timestamp)
			m.Success = (succ == 1)
			parsed, ok := parseRFC3339Time(m.Timestamp)
			if (ok && !parsed.Before(windowStart)) || matchedAlertIDs[m.AlertID] {
				mitigs = append(mitigs, m)
			}
		}
	}

	return alerts, mitigs
}

// summarizeObservedSimulation clearly separates detection, audit recommendations,
// executed containment, and actual containment success without conflating audit alerts with kills.
func summarizeObservedSimulation(resp *SimulationResponse, obsAlerts []ObservedAlert, obsMitigs []ObservedMitigation) {
	resp.ObservedAlerts = obsAlerts
	resp.ObservedMitigations = obsMitigs
	resp.ActivityDetected = len(obsAlerts) > 0

	var rules []string
	var recs []string
	seenRec := make(map[string]bool)
	for _, a := range obsAlerts {
		rules = append(rules, fmt.Sprintf("%s (%s)", a.RuleID, a.Severity))
		rec := fmt.Sprintf("%s: recommended=%s (severity=%s)", a.RuleID, a.Action, a.Severity)
		if !seenRec[rec] {
			seenRec[rec] = true
			recs = append(recs, rec)
		}
	}
	if len(rules) > 0 {
		resp.RuleTriggered = strings.Join(rules, ", ")
	} else {
		resp.RuleTriggered = "NONE"
	}
	resp.RecommendedActions = recs

	var executed []ObservedMitigation
	containmentSucceeded := false
	for _, m := range obsMitigs {
		isDestructive := m.ActionTaken == "kill" || m.ActionTaken == "freeze" || m.ActionTaken == "quarantine"
		if m.Mode == "enforce" && isDestructive {
			executed = append(executed, m)
			if m.Success {
				containmentSucceeded = true
			}
		}
	}
	resp.ExecutedMitigations = executed
	resp.ContainmentSucceeded = containmentSucceeded
}

func (s *Server) handleSimulate(w http.ResponseWriter, r *http.Request) {
	select {
	case s.simSem <- struct{}{}:
		defer func() { <-s.simSem }()
	default:
		http.Error(w, "Too many concurrent simulations; try again shortly", http.StatusTooManyRequests)
		return
	}

	var req SimulationRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON: "+err.Error(), http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// Enforce explicit disposable lab container allowlist; never touch baseline containers.
	targetName := strings.TrimSpace(req.ContainerID)
	var containerID string
	createdEphemeral := false
	if targetName != "" {
		if !isDisposableLabContainer(targetName) {
			http.Error(w, fmt.Sprintf("Forbidden: container %q is not an allowlisted disposable lab container (must begin with %q)", targetName, disposablePrefix), http.StatusForbidden)
			return
		}
		lblOut, err := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.Id}}\t{{index .Config.Labels \"containerguard.disposable\"}}", targetName).Output()
		if err != nil {
			http.Error(w, fmt.Sprintf("Forbidden: disposable target container %q could not be verified", targetName), http.StatusForbidden)
			return
		}
		parts := strings.SplitN(strings.TrimSpace(string(lblOut)), "\t", 2)
		if len(parts) != 2 || parts[1] != "true" || len(parts[0]) < 12 {
			http.Error(w, fmt.Sprintf("Forbidden: target container %q missing required label %s", targetName, disposableLabel), http.StatusForbidden)
			return
		}
		containerID = parts[0]
	} else {
		targetName = fmt.Sprintf("%s%d-%s", disposablePrefix, time.Now().Unix(), randomHexSuffix(4))
		createdEphemeral = true
	}

	start := time.Now().UTC()
	resp := SimulationResponse{
		Success:       true,
		TargetName:    targetName,
		RuleTriggered: "NONE",
		Timestamp:     start.Format("15:04:05 UTC"),
	}

	if createdEphemeral {
		createCmd := exec.CommandContext(ctx, "docker", "run", "-d", "--label", disposableLabel, "--name", targetName, "busybox:latest", "sleep", "60")
		out, err := createCmd.CombinedOutput()
		if err != nil {
			resp.Success = false
			resp.Output = "Failed to launch disposable lab container: " + strings.TrimSpace(string(out))
			resp.DurationMs = time.Since(start).Milliseconds()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		containerID = strings.TrimSpace(string(out))
		defer func() {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cleanCancel()
			_ = exec.CommandContext(cleanCtx, "docker", "rm", "-f", containerID).Run()
		}()
	}

	resp.TargetContainerID = containerID
	windowStart := time.Now().UTC()
	resp.WindowStartUTC = windowStart.Format(time.RFC3339Nano)

	var cmdOut []byte
	var cmdErr error
	switch req.Type {
	case "writable_exec":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", containerID, "sh", "-c", "echo '#!/bin/sh' > /tmp/malicious.sh && chmod +x /tmp/malicious.sh && /tmp/malicious.sh").CombinedOutput()
	case "breakout":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", containerID, "nsenter", "--help").CombinedOutput()
	case "shell_ingress":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", containerID, "/bin/sh", "-c", "id; uptime").CombinedOutput()
	case "benign":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", containerID, "sh", "-c", "ls -la / && date").CombinedOutput()
	default:
		http.Error(w, "Unknown simulation type: "+req.Type, http.StatusBadRequest)
		return
	}

	// Poll up to 1.2s for real telemetry correlation strictly scoped by immutable container_id and windowStart
	var obsAlerts []ObservedAlert
	var obsMitigs []ObservedMitigation
	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) {
		obsAlerts, obsMitigs = s.queryObservedForContainerID(containerID, windowStart)
		if len(obsAlerts) > 0 && len(obsMitigs) > 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	inspectOut, _ := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.State.Running}}", containerID).Output()
	resp.ContainerRunningAfter = strings.TrimSpace(string(inspectOut)) == "true"
	summarizeObservedSimulation(&resp, obsAlerts, obsMitigs)

	resp.Output = fmt.Sprintf(
		"Simulation type=%q in container %s (id=%s, cmd_err=%v)\nWindow Start: %s\nActivity Detected: %v (%d alert(s)) | Audit Recommendations: %v | Executed Enforce Mitigations: %d | Containment Succeeded: %v | Running After: %v\nCommand Output:\n%s",
		req.Type, targetName, containerID[:minLen(12, len(containerID))], cmdErr,
		resp.WindowStartUTC, resp.ActivityDetected, len(obsAlerts), resp.RecommendedActions,
		len(resp.ExecutedMitigations), resp.ContainmentSucceeded, resp.ContainerRunningAfter,
		strings.TrimSpace(string(cmdOut)),
	)

	resp.DurationMs = time.Since(start).Milliseconds()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func minLen(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var allowlistedPresets = map[string]string{
	"alerts":       "SELECT id, seq_num, rule_id, title, severity, action, container_name, timestamp FROM alerts ORDER BY seq_num DESC LIMIT ?",
	"mitigations":  "SELECT id, alert_id, rule_id, action_taken, mode, container_name, tgid, success, message, timestamp FROM mitigations ORDER BY rowid DESC LIMIT ?",
	"events":       "SELECT seq_num, comm, filename, container_name, captured_at FROM events ORDER BY seq_num DESC LIMIT ?",
	"summary":      "SELECT rule_id, severity, COUNT(*) AS total FROM alerts GROUP BY rule_id, severity ORDER BY total DESC LIMIT ?",
	"k8s_tenants":  "SELECT COALESCE(NULLIF(tenant,''),'UNMAPPED') AS tenant, namespace, pod_name, node_name, state, COUNT(*) AS events FROM events WHERE namespace != '' OR pod_name != '' GROUP BY tenant, namespace, pod_name, node_name, state ORDER BY events DESC LIMIT ?",
	"resources":    "SELECT sample_id, run_id, COALESCE(NULLIF(tenant,''),'-') AS tenant, namespace, pod_name, container_name, ROUND(cpu_cores_consumed, 4) AS cpu_cores, cpu_nr_throttled AS throttled, ROUND(memory_current_bytes/1048576.0, 2) AS mem_mib, ROUND(io_read_bps, 1) AS io_read_bps, ROUND(io_write_bps, 1) AS io_write_bps, cpu_psi_some_avg10 AS cpu_psi10, mem_psi_some_avg10 AS mem_psi10, io_psi_some_avg10 AS io_psi10, timestamp FROM resource_samples ORDER BY sequence DESC LIMIT ?",
	"correlations": "SELECT correlation_id, run_id, classification, confidence, ROUND(heuristic_impact_index, 3) AS impact_idx, source_tenant, source_pod, affected_tenant, affected_pod, shared_node, trigger_kind, trigger_rule_id, evidence_summary, timestamp FROM correlations ORDER BY sequence DESC LIMIT ?",
	"containment":  "SELECT action_id, run_id, mode, status, target_pod, target_tenant, action, proposed_cpu_max, orig_cpu_max, restored_cpu_max, rollback_reason, timestamp FROM containment_actions ORDER BY sequence DESC LIMIT ?",
}

var allowlistedK8sPresets = map[string]string{
	"alerts":       "SELECT id, seq_num, rule_id, title, severity, action, node_name, namespace, pod_name, tenant, container_name, timestamp FROM alerts ORDER BY seq_num DESC LIMIT ?",
	"mitigations":  "SELECT id, alert_id, rule_id, action_taken, mode, node_name, namespace, pod_name, tenant, container_name, tgid, success, message, timestamp FROM mitigations ORDER BY rowid DESC LIMIT ?",
	"events":       "SELECT seq_num, comm, filename, runtime, node_name, namespace, pod_name, tenant, state, container_name, captured_at FROM events ORDER BY seq_num DESC LIMIT ?",
	"summary":      "SELECT rule_id, severity, COALESCE(NULLIF(tenant,''),'-') AS tenant, COUNT(*) AS total FROM alerts GROUP BY rule_id, severity, tenant ORDER BY total DESC LIMIT ?",
	"k8s_tenants":  "SELECT COALESCE(NULLIF(tenant,''),'UNMAPPED') AS tenant, namespace, pod_name, node_name, state, COUNT(*) AS events FROM events WHERE namespace != '' OR pod_name != '' GROUP BY tenant, namespace, pod_name, node_name, state ORDER BY events DESC LIMIT ?",
	"resources":    "SELECT sample_id, run_id, COALESCE(NULLIF(tenant,''),'-') AS tenant, namespace, pod_name, container_name, ROUND(cpu_cores_consumed, 4) AS cpu_cores, cpu_nr_throttled AS throttled, ROUND(memory_current_bytes/1048576.0, 2) AS mem_mib, ROUND(io_read_bps, 1) AS io_read_bps, ROUND(io_write_bps, 1) AS io_write_bps, cpu_psi_some_avg10 AS cpu_psi10, mem_psi_some_avg10 AS mem_psi10, io_psi_some_avg10 AS io_psi10, timestamp FROM resource_samples ORDER BY sequence DESC LIMIT ?",
	"correlations": "SELECT correlation_id, run_id, classification, confidence, ROUND(heuristic_impact_index, 3) AS impact_idx, source_tenant, source_pod, source_node, affected_tenant, affected_pod, affected_node, shared_node, trigger_kind, trigger_rule_id, evidence_summary, timestamp FROM correlations ORDER BY sequence DESC LIMIT ?",
	"containment":  "SELECT action_id, run_id, mode, status, target_pod, target_tenant, action, proposed_cpu_max, orig_cpu_max, restored_cpu_max, rollback_reason, timestamp FROM containment_actions ORDER BY sequence DESC LIMIT ?",
}

func (s *Server) handleContainment(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.db == nil {
		s.initDB()
	}
	if s.db == nil || !s.detectTableExists(s.db, "containment_actions") {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"available": false, "actions": []interface{}{}})
		return
	}
	rows, err := s.db.Query("SELECT raw_json FROM containment_actions ORDER BY sequence DESC LIMIT 50")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()
	var list []json.RawMessage
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) == nil && json.Valid([]byte(raw)) {
			list = append(list, json.RawMessage(raw))
		}
	}
	if list == nil {
		list = []json.RawMessage{}
	}
	_ = json.NewEncoder(w).Encode(map[string]interface{}{"available": true, "count": len(list), "actions": list})
}

func (s *Server) handleCorrelations(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.db == nil {
		s.initDB()
	}
	if s.db == nil || !s.hasCorrelationTable {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"available":       false,
			"correlations":    []interface{}{},
			"classifications": []string{},
			"tenants":         []string{},
		})
		return
	}

	limit := 50
	if l := strings.TrimSpace(r.URL.Query().Get("limit")); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed >= 1 && parsed <= 200 {
			limit = parsed
		}
	}

	classFilter := strings.TrimSpace(r.URL.Query().Get("classification"))
	tenantFilter := strings.TrimSpace(r.URL.Query().Get("tenant"))
	srcTenantFilter := strings.TrimSpace(r.URL.Query().Get("source_tenant"))
	affTenantFilter := strings.TrimSpace(r.URL.Query().Get("affected_tenant"))
	runIDFilter := strings.TrimSpace(r.URL.Query().Get("run_id"))
	includeInvalid := strings.TrimSpace(r.URL.Query().Get("include_invalid")) == "1"

	var clauses []string
	var args []interface{}
	if !includeInvalid && s.detectTableExists(s.db, "run_manifests") {
		clauses = append(clauses, "run_id NOT IN (SELECT run_id FROM run_manifests WHERE status LIKE 'invalid%')")
	}
	if classFilter != "" {
		clauses = append(clauses, "classification = ?")
		args = append(args, classFilter)
	}
	if tenantFilter != "" {
		clauses = append(clauses, "(source_tenant = ? OR affected_tenant = ?)")
		args = append(args, tenantFilter, tenantFilter)
	}
	if srcTenantFilter != "" {
		clauses = append(clauses, "source_tenant = ?")
		args = append(args, srcTenantFilter)
	}
	if affTenantFilter != "" {
		clauses = append(clauses, "affected_tenant = ?")
		args = append(args, affTenantFilter)
	}
	if runIDFilter != "" {
		clauses = append(clauses, "run_id = ?")
		args = append(args, runIDFilter)
	}

	q := "SELECT raw_json FROM correlations"
	if len(clauses) > 0 {
		q += " WHERE " + strings.Join(clauses, " AND ")
	}
	q += " ORDER BY sequence DESC LIMIT ?"
	args = append(args, limit)

	rows, err := s.db.Query(q, args...)
	if err != nil {
		http.Error(w, "Query correlations error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var list []json.RawMessage
	for rows.Next() {
		var raw string
		if scanErr := rows.Scan(&raw); scanErr == nil && json.Valid([]byte(raw)) {
			list = append(list, json.RawMessage(raw))
		}
	}
	if list == nil {
		list = []json.RawMessage{}
	}

	classes := s.distinctCorrelationColumn("classification")
	srcTenants := s.distinctCorrelationColumn("source_tenant")
	affTenants := s.distinctCorrelationColumn("affected_tenant")
	tenantSet := make(map[string]bool)
	for _, t := range append(srcTenants, affTenants...) {
		if t != "" {
			tenantSet[t] = true
		}
	}
	var tenants []string
	for t := range tenantSet {
		tenants = append(tenants, t)
	}

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"available":       true,
		"count":           len(list),
		"include_invalid": includeInvalid,
		"correlations":    list,
		"classifications": classes,
		"tenants":         tenants,
	})
}

func (s *Server) distinctCorrelationColumn(col string) []string {
	var q string
	switch col {
	case "classification":
		q = "SELECT DISTINCT classification FROM correlations WHERE classification != '' ORDER BY classification ASC"
	case "source_tenant":
		q = "SELECT DISTINCT source_tenant FROM correlations WHERE source_tenant != '' ORDER BY source_tenant ASC"
	case "affected_tenant":
		q = "SELECT DISTINCT affected_tenant FROM correlations WHERE affected_tenant != '' ORDER BY affected_tenant ASC"
	default:
		return []string{}
	}
	rows, err := s.db.Query(q)
	if err != nil {
		return []string{}
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var val string
		if scanErr := rows.Scan(&val); scanErr == nil && val != "" {
			out = append(out, val)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func (s *Server) handleResources(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.db == nil {
		s.initDB()
	}
	if s.db == nil || !s.hasResourceTable {
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"available":               false,
			"configured_interval_sec": 1.0,
			"stale_threshold_sec":     5.0,
			"all_stale":               true,
			"samples":                 []interface{}{},
			"tenants":                 []string{},
			"pods":                    []string{},
			"containers":              []interface{}{},
		})
		return
	}

	limit := 50
	if l := strings.TrimSpace(r.URL.Query().Get("limit")); l != "" {
		if parsed, err := strconv.Atoi(l); err == nil && parsed >= 1 && parsed <= 200 {
			limit = parsed
		}
	}

	tenantFilter := strings.TrimSpace(r.URL.Query().Get("tenant"))
	nsFilter := strings.TrimSpace(r.URL.Query().Get("namespace"))
	podFilter := strings.TrimSpace(r.URL.Query().Get("pod"))
	containerFilter := strings.TrimSpace(r.URL.Query().Get("container_id"))

	var clauses []string
	var args []interface{}
	if tenantFilter != "" {
		clauses = append(clauses, "tenant = ?")
		args = append(args, tenantFilter)
	}
	if nsFilter != "" {
		clauses = append(clauses, "namespace = ?")
		args = append(args, nsFilter)
	}
	if podFilter != "" {
		clauses = append(clauses, "pod_name = ?")
		args = append(args, podFilter)
	}
	if containerFilter != "" {
		clauses = append(clauses, "container_id = ?")
		args = append(args, containerFilter)
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = "WHERE " + strings.Join(clauses, " AND ")
	}
	args = append(args, limit)

	query := "SELECT raw_json FROM resource_samples " + whereSQL + " ORDER BY sequence DESC LIMIT ?"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		http.Error(w, "Resource query error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	cfgInterval := s.cfg.ResourceInterval.Seconds()
	if cfgInterval <= 0 {
		cfgInterval = 1.0
	}
	staleThreshold := math.Max(3.0*cfgInterval, 5.0)
	now := time.Now().UTC()

	samples := make([]map[string]interface{}, 0)
	allStale := true
	for rows.Next() {
		var raw string
		if scanErr := rows.Scan(&raw); scanErr == nil && len(raw) > 0 {
			var obj map[string]interface{}
			if jsonErr := json.Unmarshal([]byte(raw), &obj); jsonErr != nil {
				continue
			}
			ageSec := 0.0
			stale := true
			if tsStr, ok := obj["timestamp"].(string); ok {
				if parsedTS, tOK := parseRFC3339Time(tsStr); tOK {
					ageSec = math.Max(0, now.Sub(parsedTS).Seconds())
					sampleThresh := staleThreshold
					if iv, ok := obj["interval_seconds"].(float64); ok && iv > 0 {
						sampleThresh = math.Max(sampleThresh, 3.0*iv)
					}
					stale = ageSec > sampleThresh
				}
			}
			obj["age_seconds"] = math.Round(ageSec*100) / 100
			obj["is_stale"] = stale
			if !stale {
				allStale = false
			}
			samples = append(samples, obj)
		}
	}
	if len(samples) == 0 {
		allStale = true
	}

	tenants := s.distinctResourceColumn("tenant")
	pods := s.distinctResourceColumn("pod_name")
	containers := s.distinctResourceContainers()

	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"available":               true,
		"server_time_utc":         now.Format(time.RFC3339Nano),
		"configured_interval_sec": cfgInterval,
		"stale_threshold_sec":     staleThreshold,
		"all_stale":               allStale,
		"count":                   len(samples),
		"samples":                 samples,
		"tenants":                 tenants,
		"pods":                    pods,
		"containers":              containers,
	})
}

func (s *Server) distinctResourceContainers() []map[string]string {
	rows, err := s.db.Query("SELECT DISTINCT container_id, COALESCE(NULLIF(container_name,''), container_id) AS cname FROM resource_samples ORDER BY cname ASC")
	if err != nil {
		return []map[string]string{}
	}
	defer rows.Close()
	out := []map[string]string{}
	for rows.Next() {
		var cid, cname string
		if err := rows.Scan(&cid, &cname); err == nil && cid != "" {
			out = append(out, map[string]string{"id": cid, "label": cname})
		}
	}
	return out
}

func (s *Server) distinctResourceColumn(col string) []string {
	var q string
	switch col {
	case "tenant":
		q = "SELECT DISTINCT tenant FROM resource_samples WHERE tenant != '' ORDER BY tenant ASC"
	case "pod_name":
		q = "SELECT DISTINCT pod_name FROM resource_samples WHERE pod_name != '' ORDER BY pod_name ASC"
	default:
		return []string{}
	}
	rows, err := s.db.Query(q)
	if err != nil {
		return []string{}
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err == nil && v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (s *Server) handleSQLQuery(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.initDB()
	}
	if s.db == nil {
		http.Error(w, "Database unavailable", http.StatusServiceUnavailable)
		return
	}

	if rawQ := strings.TrimSpace(r.URL.Query().Get("q")); rawQ != "" {
		http.Error(w, "Raw SQL queries are disabled; use allowlisted ?preset=alerts|mitigations|events|summary|k8s_tenants", http.StatusForbidden)
		return
	}

	preset := strings.TrimSpace(r.URL.Query().Get("preset"))
	if preset == "" {
		preset = "alerts"
	}

	presetMap := allowlistedPresets
	if s.hasK8sCols {
		presetMap = allowlistedK8sPresets
	}
	sqlTemplate, ok := presetMap[preset]
	if !ok {
		http.Error(w, "Invalid preset; allowed values: alerts, mitigations, events, summary, k8s_tenants", http.StatusBadRequest)
		return
	}

	limit := 25
	if limitStr := strings.TrimSpace(r.URL.Query().Get("limit")); limitStr != "" {
		parsed, err := strconv.Atoi(limitStr)
		if err != nil || parsed < 1 || parsed > 100 {
			http.Error(w, "Invalid limit: must be an integer between 1 and 100", http.StatusBadRequest)
			return
		}
		limit = parsed
	}

	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()

	rows, err := s.db.QueryContext(ctx, sqlTemplate, limit)
	if err != nil {
		http.Error(w, "Query error: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer rows.Close()

	cols, _ := rows.Columns()
	var results []map[string]interface{}
	for rows.Next() {
		values := make([]interface{}, len(cols))
		valuePtrs := make([]interface{}, len(cols))
		for i := range values {
			valuePtrs[i] = &values[i]
		}
		_ = rows.Scan(valuePtrs...)
		rowMap := make(map[string]interface{})
		for i, col := range cols {
			val := values[i]
			if b, ok := val.([]byte); ok {
				rowMap[col] = string(b)
			} else {
				rowMap[col] = val
			}
		}
		results = append(results, rowMap)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"preset":  preset,
		"limit":   limit,
		"columns": cols,
		"rows":    results,
		"count":   len(results),
	})
}

// Embedded Single Page Application
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	indexPath := filepath.Join(s.cfg.RootDir, "cmd/cg-web/index.html")
	if data, err := os.ReadFile(indexPath); err == nil {
		_, _ = w.Write(data)
		return
	}
	_, _ = w.Write([]byte(htmlTemplate))
}

//go:embed index.html
var htmlTemplate string
