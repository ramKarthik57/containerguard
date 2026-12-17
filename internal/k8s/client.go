package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// NodeInfo represents read-only Kubernetes Node metadata used for shared-kernel and runtime checks.
type NodeInfo struct {
	Name                    string
	BootID                  string
	ContainerRuntimeVersion string
	Labels                  map[string]string
}

// NamespaceInfo represents read-only Kubernetes Namespace metadata.
type NamespaceInfo struct {
	Name   string
	Labels map[string]string
}

// ContainerStatusInfo holds immutable container identity inside a Kubernetes Pod.
type ContainerStatusInfo struct {
	Name         string
	ContainerID  string // 64-hex runtime ID without scheme
	Runtime      string // "containerd", "docker", "cri-o"
	Image        string
	RestartCount int
	StartedAt    time.Time
	Ready        bool
	Running      bool
}

// PodInfo represents read-only Kubernetes Pod metadata.
type PodInfo struct {
	Name       string
	Namespace  string
	UID        string
	NodeName   string
	Phase      string
	Labels     map[string]string
	Containers []ContainerStatusInfo
}

// APIClient defines minimal read-only Kubernetes discovery methods matching least-privilege RBAC.
type APIClient interface {
	ListNodes(ctx context.Context) ([]NodeInfo, error)
	ListNamespaces(ctx context.Context) ([]NamespaceInfo, error)
	ListPods(ctx context.Context, nodeName string) ([]PodInfo, error)
}

// ClientConfig selects either in-cluster ServiceAccount auth or an explicit kubeconfig path.
type ClientConfig struct {
	InCluster      bool
	KubeconfigPath string
	Timeout        time.Duration
}

// HTTPClient is a lightweight zero-external-k8s-dep Kubernetes REST client.
type HTTPClient struct {
	baseURL     string
	bearerToken string
	httpClient  *http.Client
}

// NewClient constructs a read-only Kubernetes API client.
func NewClient(cfg ClientConfig) (*HTTPClient, error) {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if cfg.InCluster {
		return newInClusterClient(timeout)
	}
	if strings.TrimSpace(cfg.KubeconfigPath) == "" {
		return nil, fmt.Errorf("kubeconfig path is required when in-cluster mode is disabled")
	}
	return newKubeconfigClient(cfg.KubeconfigPath, timeout)
}

func newInClusterClient(timeout time.Duration) (*HTTPClient, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_HOST/PORT not set")
	}
	tokenBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount token: %w", err)
	}
	caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, fmt.Errorf("read serviceaccount ca.crt: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caBytes) {
		return nil, fmt.Errorf("failed to parse serviceaccount CA certificate")
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:    pool,
			MinVersion: tls.VersionTLS12,
		},
	}
	return &HTTPClient{
		baseURL:     fmt.Sprintf("https://%s:%s", host, port),
		bearerToken: strings.TrimSpace(string(tokenBytes)),
		httpClient:  &http.Client{Transport: tr, Timeout: timeout},
	}, nil
}

type rawKubeconfig struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server                   string `yaml:"server"`
			CertificateAuthorityData string `yaml:"certificate-authority-data"`
			CertificateAuthority     string `yaml:"certificate-authority"`
			InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			ClientCertificateData string `yaml:"client-certificate-data"`
			ClientCertificate     string `yaml:"client-certificate"`
			ClientKeyData         string `yaml:"client-key-data"`
			ClientKey             string `yaml:"client-key"`
			Token                 string `yaml:"token"`
		} `yaml:"user"`
	} `yaml:"users"`
}

func newKubeconfigClient(path string, timeout time.Duration) (*HTTPClient, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read kubeconfig %s: %w", path, err)
	}
	var kc rawKubeconfig
	if err := yaml.Unmarshal(data, &kc); err != nil {
		return nil, fmt.Errorf("parse kubeconfig: %w", err)
	}

	ctxName := kc.CurrentContext
	var clusterName, userName string
	for _, c := range kc.Contexts {
		if ctxName == "" || c.Name == ctxName {
			clusterName = c.Context.Cluster
			userName = c.Context.User
			break
		}
	}
	if clusterName == "" && len(kc.Clusters) > 0 {
		clusterName = kc.Clusters[0].Name
	}

	var server string
	var caPEM []byte
	var insecure bool
	baseDir := filepath.Dir(path)
	for _, cl := range kc.Clusters {
		if cl.Name == clusterName {
			server = strings.TrimRight(cl.Cluster.Server, "/")
			insecure = cl.Cluster.InsecureSkipTLSVerify
			if cl.Cluster.CertificateAuthorityData != "" {
				caPEM, err = base64.StdEncoding.DecodeString(cl.Cluster.CertificateAuthorityData)
				if err != nil {
					return nil, fmt.Errorf("decode kubeconfig CA: %w", err)
				}
			} else if cl.Cluster.CertificateAuthority != "" {
				caPath := cl.Cluster.CertificateAuthority
				if !filepath.IsAbs(caPath) {
					caPath = filepath.Join(baseDir, caPath)
				}
				caPEM, err = os.ReadFile(caPath)
				if err != nil {
					return nil, fmt.Errorf("read kubeconfig CA file: %w", err)
				}
			}
			break
		}
	}
	if server == "" {
		return nil, fmt.Errorf("no Kubernetes API server found in kubeconfig")
	}

	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: insecure,
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("invalid PEM in kubeconfig certificate-authority")
		}
		tlsCfg.RootCAs = pool
	}

	var token string
	for _, u := range kc.Users {
		if u.Name == userName || (userName == "" && len(kc.Users) == 1) {
			token = strings.TrimSpace(u.User.Token)
			certPEM, keyPEM, err := loadUserCertPair(baseDir, u.User.ClientCertificateData, u.User.ClientCertificate, u.User.ClientKeyData, u.User.ClientKey)
			if err != nil {
				return nil, err
			}
			if len(certPEM) > 0 && len(keyPEM) > 0 {
				cert, err := tls.X509KeyPair(certPEM, keyPEM)
				if err != nil {
					return nil, fmt.Errorf("load kubeconfig client cert: %w", err)
				}
				tlsCfg.Certificates = []tls.Certificate{cert}
			}
			break
		}
	}

	return &HTTPClient{
		baseURL:     server,
		bearerToken: token,
		httpClient: &http.Client{
			Transport: &http.Transport{TLSClientConfig: tlsCfg},
			Timeout:   timeout,
		},
	}, nil
}

func loadUserCertPair(baseDir, certData, certFile, keyData, keyFile string) ([]byte, []byte, error) {
	var certPEM, keyPEM []byte
	var err error
	if certData != "" {
		certPEM, err = base64.StdEncoding.DecodeString(certData)
		if err != nil {
			return nil, nil, fmt.Errorf("decode client cert: %w", err)
		}
	} else if certFile != "" {
		p := certFile
		if !filepath.IsAbs(p) {
			p = filepath.Join(baseDir, p)
		}
		certPEM, err = os.ReadFile(p)
		if err != nil {
			return nil, nil, fmt.Errorf("read client cert: %w", err)
		}
	}
	if keyData != "" {
		keyPEM, err = base64.StdEncoding.DecodeString(keyData)
		if err != nil {
			return nil, nil, fmt.Errorf("decode client key: %w", err)
		}
	} else if keyFile != "" {
		p := keyFile
		if !filepath.IsAbs(p) {
			p = filepath.Join(baseDir, p)
		}
		keyPEM, err = os.ReadFile(p)
		if err != nil {
			return nil, nil, fmt.Errorf("read client key: %w", err)
		}
	}
	return certPEM, keyPEM, nil
}

func (c *HTTPClient) getJSON(ctx context.Context, path string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("k8s API %s returned %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.NewDecoder(resp.Body).Decode(dst)
}

func (c *HTTPClient) ListNodes(ctx context.Context) ([]NodeInfo, error) {
	var raw struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Status struct {
				NodeInfo struct {
					BootID                  string `json:"bootID"`
					ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
				} `json:"nodeInfo"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.getJSON(ctx, "/api/v1/nodes", &raw); err != nil {
		return nil, err
	}
	out := make([]NodeInfo, 0, len(raw.Items))
	for _, it := range raw.Items {
		out = append(out, NodeInfo{
			Name:                    it.Metadata.Name,
			BootID:                  it.Status.NodeInfo.BootID,
			ContainerRuntimeVersion: it.Status.NodeInfo.ContainerRuntimeVersion,
			Labels:                  it.Metadata.Labels,
		})
	}
	return out, nil
}

func (c *HTTPClient) ListNamespaces(ctx context.Context) ([]NamespaceInfo, error) {
	var raw struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
		} `json:"items"`
	}
	if err := c.getJSON(ctx, "/api/v1/namespaces", &raw); err != nil {
		return nil, err
	}
	out := make([]NamespaceInfo, 0, len(raw.Items))
	for _, it := range raw.Items {
		out = append(out, NamespaceInfo{
			Name:   it.Metadata.Name,
			Labels: it.Metadata.Labels,
		})
	}
	return out, nil
}

type rawContainerStatus struct {
	Name         string `json:"name"`
	ContainerID  string `json:"containerID"`
	Image        string `json:"image"`
	RestartCount int    `json:"restartCount"`
	Ready        bool   `json:"ready"`
	State        struct {
		Running *struct {
			StartedAt time.Time `json:"startedAt"`
		} `json:"running"`
	} `json:"state"`
}

func (c *HTTPClient) ListPods(ctx context.Context, nodeName string) ([]PodInfo, error) {
	path := "/api/v1/pods"
	if strings.TrimSpace(nodeName) != "" {
		path += "?fieldSelector=" + url.QueryEscape("spec.nodeName="+nodeName)
	}
	var raw struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Namespace         string            `json:"namespace"`
				UID               string            `json:"uid"`
				Labels            map[string]string `json:"labels"`
				DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
			} `json:"metadata"`
			Spec struct {
				NodeName string `json:"nodeName"`
			} `json:"spec"`
			Status struct {
				Phase                      string               `json:"phase"`
				ContainerStatuses          []rawContainerStatus `json:"containerStatuses"`
				InitContainerStatuses      []rawContainerStatus `json:"initContainerStatuses"`
				EphemeralContainerStatuses []rawContainerStatus `json:"ephemeralContainerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := c.getJSON(ctx, path, &raw); err != nil {
		return nil, err
	}

	out := make([]PodInfo, 0, len(raw.Items))
	for _, it := range raw.Items {
		if it.Metadata.DeletionTimestamp != nil && it.Status.Phase == "Succeeded" {
			continue
		}
		allStatuses := make([]rawContainerStatus, 0, len(it.Status.ContainerStatuses)+len(it.Status.InitContainerStatuses)+len(it.Status.EphemeralContainerStatuses))
		allStatuses = append(allStatuses, it.Status.InitContainerStatuses...)
		allStatuses = append(allStatuses, it.Status.ContainerStatuses...)
		allStatuses = append(allStatuses, it.Status.EphemeralContainerStatuses...)

		cs := make([]ContainerStatusInfo, 0, len(allStatuses))
		for _, st := range allStatuses {
			rt, cid := NormalizeRuntimeContainerID(st.ContainerID)
			if cid == "" {
				continue
			}
			var startedAt time.Time
			running := st.State.Running != nil
			if running {
				startedAt = st.State.Running.StartedAt
			}
			cs = append(cs, ContainerStatusInfo{
				Name:         st.Name,
				ContainerID:  cid,
				Runtime:      rt,
				Image:        st.Image,
				RestartCount: st.RestartCount,
				StartedAt:    startedAt,
				Ready:        st.Ready,
				Running:      running,
			})
		}

		out = append(out, PodInfo{
			Name:       it.Metadata.Name,
			Namespace:  it.Metadata.Namespace,
			UID:        it.Metadata.UID,
			NodeName:   it.Spec.NodeName,
			Phase:      it.Status.Phase,
			Labels:     it.Metadata.Labels,
			Containers: cs,
		})
	}
	return out, nil
}

// NormalizeRuntimeContainerID strips runtime URI schemes like "containerd://".
func NormalizeRuntimeContainerID(raw string) (runtimeName string, containerID string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if idx := strings.Index(raw, "://"); idx > 0 {
		runtimeName = strings.ToLower(raw[:idx])
		containerID = strings.ToLower(raw[idx+3:])
		return runtimeName, containerID
	}
	return "", strings.ToLower(raw)
}
