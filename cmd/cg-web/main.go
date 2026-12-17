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
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const (
	disposablePrefix = "cg-lab-"
	disposableLabel  = "containerguard.disposable=true"
)

// Config holds runtime settings for the cg-web server.
type Config struct {
	BindAddr       string
	Port           int
	AllowNonLocal  bool
	EnableControls bool
	AdminToken     string
	MetricsURL     string
	DBPath         string
	ConfigPath     string
	RootDir        string
}

type Server struct {
	cfg        Config
	mu         sync.RWMutex
	daemonPID  int
	db         *sql.DB
	clients    map[chan []byte]bool
	clientMu   sync.Mutex
	lastScrape map[string]float64
	lastStatus []byte
	simSem     chan struct{}
}

type StatusResponse struct {
	DaemonRunning   bool               `json:"daemon_running"`
	DaemonPID       int                `json:"daemon_pid"`
	KernelVersion   string             `json:"kernel_version"`
	Metrics         map[string]float64 `json:"metrics"`
	InvariantValid  bool               `json:"invariant_valid"`
	ProofText       string             `json:"proof_text"`
	Containers      []ContainerInfo    `json:"containers"`
	ReadOnly        bool               `json:"read_only"`
	ControlsEnabled bool               `json:"controls_enabled"`
	BindAddr        string             `json:"bind_addr"`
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
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	Action   string `json:"action"`
}

type ObservedMitigation struct {
	ID          string `json:"id"`
	RuleID      string `json:"rule_id"`
	ActionTaken string `json:"action_taken"`
	Mode        string `json:"mode"`
	Success     bool   `json:"success"`
	Message     string `json:"message"`
}

type SimulationResponse struct {
	Success               bool                 `json:"success"`
	Intercepted           bool                 `json:"intercepted"`
	RuleTriggered         string               `json:"rule_triggered"`
	ActionTaken           string               `json:"action_taken"`
	Target                string               `json:"target"`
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

// ValidateServerConfig enforces loopback-only default and fail-closed binding checks.
func ValidateServerConfig(cfg Config) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return fmt.Errorf("invalid listen port %d", cfg.Port)
	}
	if strings.TrimSpace(cfg.BindAddr) == "" {
		return fmt.Errorf("bind address cannot be empty")
	}
	if !isLoopbackHost(cfg.BindAddr) {
		if !cfg.AllowNonLocal {
			return fmt.Errorf("refusing non-local bind address %q without -allow-non-local", cfg.BindAddr)
		}
		if len(strings.TrimSpace(cfg.AdminToken)) < 16 {
			return fmt.Errorf("non-local bind address %q requires an admin token (>= 16 chars)", cfg.BindAddr)
		}
	}
	if cfg.EnableControls && len(strings.TrimSpace(cfg.AdminToken)) < 16 {
		return fmt.Errorf("enabled operator controls require an admin token (>= 16 chars)")
	}
	return nil
}

func generateRandomToken() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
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
	bindAddr := flag.String("bind", "127.0.0.1", "HTTP listen IP/host (loopback by default)")
	port := flag.Int("port", 8080, "Web dashboard HTTP listen port")
	allowNonLocal := flag.Bool("allow-non-local", false, "Explicitly opt in to non-loopback HTTP binding (requires -admin-token)")
	enableControls := flag.Bool("enable-controls", false, "Enable mutating lab simulation and reload controls (read-only by default)")
	adminToken := flag.String("admin-token", os.Getenv("CG_WEB_ADMIN_TOKEN"), "Operator bearer/header token for protected controls")
	metricsURL := flag.String("metrics-url", "http://127.0.0.1:9115/metrics", "ContainerGuard Prometheus metrics endpoint")
	dbPath := flag.String("db", "docs/evidence/containerguard_evidence.db", "SQLite evidence database path")
	configPath := flag.String("config", "configs/containerguard.yaml", "YAML policy configuration path")
	rootDir := flag.String("root", ".", "Project root directory")
	flag.Parse()

	absRoot, err := filepath.Abs(*rootDir)
	if err != nil {
		log.Fatalf("Failed to resolve root dir: %v", err)
	}

	token := strings.TrimSpace(*adminToken)
	if (*enableControls || !isLoopbackHost(*bindAddr)) && token == "" {
		generated, gErr := generateRandomToken()
		if gErr != nil {
			log.Fatalf("Failed to generate operator token: %v", gErr)
		}
		token = generated
		log.Printf("[cg-web] Generated ephemeral operator token (pass via X-CG-Token or Authorization: Bearer): %s", token)
	}

	mURL := strings.Replace(*metricsURL, "localhost", "127.0.0.1", 1)

	cfg := Config{
		BindAddr:       *bindAddr,
		Port:           *port,
		AllowNonLocal:  *allowNonLocal,
		EnableControls: *enableControls,
		AdminToken:     token,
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

	// Background scraper & SSE broadcaster (observation only; never auto-spawns privileged daemons)
	go srv.broadcastLoop()

	addr := net.JoinHostPort(cfg.BindAddr, strconv.Itoa(cfg.Port))
	log.Printf("[cg-web] Listening on http://%s (read_only=%v, controls_enabled=%v)", addr, !cfg.EnableControls, cfg.EnableControls)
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
	mux.HandleFunc("/api/status", s.requireReadAuth(s.handleStatus))
	mux.HandleFunc("/api/events", s.requireReadAuth(s.handleEvents))
	mux.HandleFunc("/api/alerts", s.requireReadAuth(s.handleAlerts))
	mux.HandleFunc("/api/mitigations", s.requireReadAuth(s.handleMitigations))
	mux.HandleFunc("/api/stream", s.requireReadAuth(s.handleSSE))
	mux.HandleFunc("/api/query", s.requireReadAuth(s.handleSQLQuery))
	mux.HandleFunc("/api/action/simulate", s.requireOperatorAuth(s.handleSimulate))
	mux.HandleFunc("/api/action/hot-reload", s.requireOperatorAuth(s.handleHotReload))
	mux.HandleFunc("/api/action/daemon", s.requireOperatorAuth(s.handleDaemonControl))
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
	host := u.Hostname()
	if isLoopbackHost(s.cfg.BindAddr) {
		return isLoopbackHost(host)
	}
	return strings.EqualFold(host, s.cfg.BindAddr)
}

// requireReadAuth enforces bearer auth on read endpoints when non-local binding is active.
func (s *Server) requireReadAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(s.cfg.BindAddr) {
			if !s.validToken(s.extractToken(r)) {
				http.Error(w, "Unauthorized: valid operator token required for non-local access", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

// requireOperatorAuth enforces read-only gating, CSRF origin verification, and token auth on mutating actions.
func (s *Server) requireOperatorAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.cfg.EnableControls {
			http.Error(w, "Forbidden: web console is in read-only mode (enable with -enable-controls)", http.StatusForbidden)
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

func (s *Server) initDB() {
	if _, err := os.Stat(s.cfg.DBPath); err == nil {
		db, err := sql.Open("sqlite", s.cfg.DBPath+"?mode=ro&_journal=WAL")
		if err == nil {
			s.db = db
			log.Printf("[cg-web] Opened SQLite database in read-only WAL mode: %s", s.cfg.DBPath)
		}
	}
}

func (s *Server) detectDaemon() {
	out, err := exec.Command("pgrep", "-f", "bin/containerguard").Output()
	if err == nil {
		pids := strings.Fields(string(out))
		if len(pids) > 0 {
			pid, _ := strconv.Atoi(pids[0])
			s.mu.Lock()
			s.daemonPID = pid
			s.mu.Unlock()
			return
		}
	}
	s.mu.Lock()
	s.daemonPID = 0
	s.mu.Unlock()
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
	s.detectDaemon()
	metrics := s.scrapeMetrics()
	containers := s.getContainers()
	kernelOut, _ := exec.Command("uname", "-r").Output()

	hooks := metrics["containerguard_hook_calls_total"]
	submits := metrics["containerguard_ringbuf_submitted_total"]
	drops := metrics["containerguard_ringbuf_reserve_drops_total"]
	invSat := len(metrics) > 0 && metrics["containerguard_loss_invariant_satisfied"] == 1

	proof := fmt.Sprintf("%.0f (Hooks) = %.0f (Submissions) + %.0f (Drops)", hooks, submits, drops)

	s.mu.RLock()
	daemonPID := s.daemonPID
	s.mu.RUnlock()

	return StatusResponse{
		DaemonRunning:   daemonPID > 0 && len(metrics) > 0,
		DaemonPID:       daemonPID,
		KernelVersion:   strings.TrimSpace(string(kernelOut)),
		Metrics:         metrics,
		InvariantValid:  invSat,
		ProofText:       proof,
		Containers:      containers,
		ReadOnly:        !s.cfg.EnableControls,
		ControlsEnabled: s.cfg.EnableControls,
		BindAddr:        s.cfg.BindAddr,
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
		rows, err := s.db.Query(`SELECT seq_num, timestamp_ns, captured_at, tgid, comm, filename, container_id, container_name FROM events ORDER BY seq_num DESC LIMIT ?`, limit)
		if err == nil {
			defer rows.Close()
			var events []map[string]interface{}
			for rows.Next() {
				var seq int64
				var ts int64
				var capturedAt string
				var tgid uint32
				var comm, filename, cid, cname string
				_ = rows.Scan(&seq, &ts, &capturedAt, &tgid, &comm, &filename, &cid, &cname)
				events = append(events, map[string]interface{}{
					"id":             seq,
					"seq_num":        seq,
					"timestamp_ns":   ts,
					"captured_at":    capturedAt,
					"pid":            tgid,
					"tgid":           tgid,
					"comm":           comm,
					"filename":       filename,
					"container_id":   cid,
					"container_name": cname,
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
		rows, err := s.db.Query(`SELECT id, seq_num, rule_id, title, severity, action, container_id, container_name, timestamp FROM alerts ORDER BY seq_num DESC LIMIT 50`)
		if err == nil {
			defer rows.Close()
			var alerts []map[string]interface{}
			for rows.Next() {
				var id, ruleID, title, severity, action, cid, cname, ts string
				var seq int64
				_ = rows.Scan(&id, &seq, &ruleID, &title, &severity, &action, &cid, &cname, &ts)
				alerts = append(alerts, map[string]interface{}{
					"id":             id,
					"seq_num":        seq,
					"rule_id":        ruleID,
					"title":          title,
					"severity":       severity,
					"action":         action,
					"container_id":   cid,
					"container_name": cname,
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
		rows, err := s.db.Query(`SELECT id, alert_id, rule_id, action_taken, mode, container_id, container_name, tgid, success, message, timestamp FROM mitigations ORDER BY rowid DESC LIMIT 50`)
		if err == nil {
			defer rows.Close()
			var mitigations []map[string]interface{}
			for rows.Next() {
				var id, alertID, ruleID, actionTaken, mode, cid, cname, message, ts string
				var tgid uint32
				var success int
				_ = rows.Scan(&id, &alertID, &ruleID, &actionTaken, &mode, &cid, &cname, &tgid, &success, &message, &ts)
				mitigations = append(mitigations, map[string]interface{}{
					"id":             id,
					"alert_id":       alertID,
					"rule_id":        ruleID,
					"action_taken":   actionTaken,
					"mode":           mode,
					"container_id":   cid,
					"container_name": cname,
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

func (s *Server) queryObservedForContainer(containerName string) ([]ObservedAlert, []ObservedMitigation) {
	var alerts []ObservedAlert
	var mitigs []ObservedMitigation
	if s.db == nil {
		return alerts, mitigs
	}

	aRows, err := s.db.Query(`SELECT id, rule_id, severity, action FROM alerts WHERE container_name = ? ORDER BY seq_num DESC LIMIT 10`, containerName)
	if err == nil {
		defer aRows.Close()
		for aRows.Next() {
			var a ObservedAlert
			_ = aRows.Scan(&a.ID, &a.RuleID, &a.Severity, &a.Action)
			alerts = append(alerts, a)
		}
	}

	mRows, err := s.db.Query(`SELECT id, rule_id, action_taken, mode, success, message FROM mitigations WHERE container_name = ? ORDER BY rowid DESC LIMIT 10`, containerName)
	if err == nil {
		defer mRows.Close()
		for mRows.Next() {
			var m ObservedMitigation
			var succ int
			_ = mRows.Scan(&m.ID, &m.RuleID, &m.ActionTaken, &m.Mode, &succ, &m.Message)
			m.Success = (succ == 1)
			mitigs = append(mitigs, m)
		}
	}

	return alerts, mitigs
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

	// Enforce explicit disposable lab container allowlist; never touch baseline containers.
	targetName := strings.TrimSpace(req.ContainerID)
	createdEphemeral := false
	if targetName != "" {
		if !isDisposableLabContainer(targetName) {
			http.Error(w, fmt.Sprintf("Forbidden: container %q is not an allowlisted disposable lab container (must begin with %q)", targetName, disposablePrefix), http.StatusForbidden)
			return
		}
		lblOut, err := exec.Command("docker", "inspect", "--format", "{{index .Config.Labels \"containerguard.disposable\"}}", targetName).Output()
		if err != nil || strings.TrimSpace(string(lblOut)) != "true" {
			http.Error(w, fmt.Sprintf("Forbidden: target container %q missing required label %s", targetName, disposableLabel), http.StatusForbidden)
			return
		}
	} else {
		randSuffix, _ := generateRandomToken()
		if len(randSuffix) > 8 {
			randSuffix = randSuffix[:8]
		}
		targetName = fmt.Sprintf("%s%d-%s", disposablePrefix, time.Now().Unix(), randSuffix)
		createdEphemeral = true
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	start := time.Now()
	resp := SimulationResponse{
		Success:       true,
		Target:        targetName,
		RuleTriggered: "NONE",
		ActionTaken:   "none",
		Timestamp:     time.Now().UTC().Format("15:04:05 UTC"),
	}

	if createdEphemeral {
		createCmd := exec.CommandContext(ctx, "docker", "run", "-d", "--label", disposableLabel, "--name", targetName, "busybox:latest", "sleep", "60")
		if out, err := createCmd.CombinedOutput(); err != nil {
			resp.Success = false
			resp.Output = "Failed to launch disposable lab container: " + strings.TrimSpace(string(out))
			resp.DurationMs = time.Since(start).Milliseconds()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
		defer func() {
			cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cleanCancel()
			_ = exec.CommandContext(cleanCtx, "docker", "rm", "-f", targetName).Run()
		}()
	}

	var cmdOut []byte
	var cmdErr error
	switch req.Type {
	case "writable_exec":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", targetName, "sh", "-c", "echo '#!/bin/sh' > /tmp/malicious.sh && chmod +x /tmp/malicious.sh && /tmp/malicious.sh").CombinedOutput()
	case "breakout":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", targetName, "nsenter", "--help").CombinedOutput()
	case "shell_ingress":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", targetName, "/bin/sh", "-c", "id; uptime").CombinedOutput()
	case "benign":
		cmdOut, cmdErr = exec.CommandContext(ctx, "docker", "exec", targetName, "sh", "-c", "ls -la / && date").CombinedOutput()
	default:
		http.Error(w, "Unknown simulation type: "+req.Type, http.StatusBadRequest)
		return
	}

	// Poll up to 1.2s for real telemetry correlation in SQLite (or fall back gracefully if no DB)
	var obsAlerts []ObservedAlert
	var obsMitigs []ObservedMitigation
	deadline := time.Now().Add(1200 * time.Millisecond)
	for time.Now().Before(deadline) {
		obsAlerts, obsMitigs = s.queryObservedForContainer(targetName)
		if len(obsAlerts) > 0 && len(obsMitigs) > 0 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	inspectOut, _ := exec.CommandContext(ctx, "docker", "inspect", "--format", "{{.State.Running}}", targetName).Output()
	resp.ContainerRunningAfter = strings.TrimSpace(string(inspectOut)) == "true"
	resp.ObservedAlerts = obsAlerts
	resp.ObservedMitigations = obsMitigs
	resp.Intercepted = len(obsAlerts) > 0

	if len(obsAlerts) > 0 {
		var rules []string
		for _, a := range obsAlerts {
			rules = append(rules, fmt.Sprintf("%s (%s)", a.RuleID, a.Severity))
		}
		resp.RuleTriggered = strings.Join(rules, ", ")
	}
	if len(obsMitigs) > 0 {
		var actions []string
		for _, m := range obsMitigs {
			actions = append(actions, fmt.Sprintf("%s [%s, success=%v]", m.ActionTaken, m.Mode, m.Success))
		}
		resp.ActionTaken = strings.Join(actions, "; ")
	}

	resp.Output = fmt.Sprintf(
		"Simulation type=%q executed in disposable container %q (cmd_err=%v).\nObserved Alerts: %d | Observed Mitigations: %d | Container Running After: %v\nCommand Output:\n%s",
		req.Type, targetName, cmdErr, len(obsAlerts), len(obsMitigs), resp.ContainerRunningAfter, strings.TrimSpace(string(cmdOut)),
	)

	resp.DurationMs = time.Since(start).Milliseconds()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleHotReload(w http.ResponseWriter, r *http.Request) {
	s.detectDaemon()
	s.mu.RLock()
	pid := s.daemonPID
	s.mu.RUnlock()

	if pid <= 0 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "ContainerGuard daemon is not currently running",
		})
		return
	}

	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	time.Sleep(300 * time.Millisecond)
	metrics := s.scrapeMetrics()
	drops := metrics["containerguard_ringbuf_reserve_drops_total"]

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"success":        true,
		"message":        fmt.Sprintf("SIGHUP sent to PID %d. Active YAML configuration reloaded.", pid),
		"events_dropped": drops,
		"invariant":      len(metrics) > 0 && metrics["containerguard_loss_invariant_satisfied"] == 1,
		"timestamp":      time.Now().UTC().Format("15:04:05 UTC"),
	})
}

func (s *Server) handleDaemonControl(w http.ResponseWriter, r *http.Request) {
	action := r.URL.Query().Get("action")
	if action == "stop" {
		s.detectDaemon()
		s.mu.RLock()
		pid := s.daemonPID
		s.mu.RUnlock()
		if pid > 0 {
			if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
				http.Error(w, "Failed to signal daemon: "+err.Error(), http.StatusInternalServerError)
				return
			}
			s.mu.Lock()
			s.daemonPID = 0
			s.mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{"success": true, "status": "stopped"})
		return
	}

	http.Error(w, "Unsupported daemon control action", http.StatusBadRequest)
}

var allowlistedPresets = map[string]string{
	"alerts":      "SELECT id, seq_num, rule_id, title, severity, action, container_name, timestamp FROM alerts ORDER BY seq_num DESC LIMIT ?",
	"mitigations": "SELECT id, alert_id, rule_id, action_taken, mode, container_name, tgid, success, message, timestamp FROM mitigations ORDER BY rowid DESC LIMIT ?",
	"events":      "SELECT seq_num, comm, filename, container_name, captured_at FROM events ORDER BY seq_num DESC LIMIT ?",
	"summary":     "SELECT rule_id, severity, COUNT(*) AS total FROM alerts GROUP BY rule_id, severity ORDER BY total DESC LIMIT ?",
}

func (s *Server) handleSQLQuery(w http.ResponseWriter, r *http.Request) {
	if s.db == nil {
		s.initDB()
	}
	if s.db == nil {
		http.Error(w, "Database unavailable", http.StatusServiceUnavailable)
		return
	}

	// Reject arbitrary raw SQL queries; require allowlisted preset templates.
	if rawQ := strings.TrimSpace(r.URL.Query().Get("q")); rawQ != "" {
		http.Error(w, "Raw SQL queries are disabled; use allowlisted ?preset=alerts|mitigations|events|summary", http.StatusForbidden)
		return
	}

	preset := strings.TrimSpace(r.URL.Query().Get("preset"))
	if preset == "" {
		preset = "alerts"
	}

	sqlTemplate, ok := allowlistedPresets[preset]
	if !ok {
		http.Error(w, "Invalid preset; allowed values: alerts, mitigations, events, summary", http.StatusBadRequest)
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
