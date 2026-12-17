package k8s

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

var (
	hex64Re      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	podSliceRe   = regexp.MustCompile(`-pod([0-9a-f_]+)\.slice$`)
	podCgroupRe  = regexp.MustCompile(`^pod([0-9a-f-]+)$`)
	uuid32NoDash = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// ParsedCgroup describes structured runtime identifiers parsed from a cgroup v2 path.
type ParsedCgroup struct {
	NormalizedPath           string
	CanonicalContainerPath   string
	SubCgroupRelPath         string
	ContainerID              string
	Runtime                  string
	PodUID                   string
	KindNodeDockerID         string
	IsKubePod                bool
	IsCanonicalContainerRoot bool
	IsDescendantSubCgroup    bool
	IsNodeInfra              bool
	IsHostSlice              bool
}

// CgroupEntry binds a live cgroup v2 directory inode to its parsed identity.
type CgroupEntry struct {
	Inode  uint64
	Parsed ParsedCgroup
}

// ParseCgroupPath parses systemd, cgroupfs, Docker, and kind-nested Kubernetes cgroup v2 paths.
func ParseCgroupPath(relPath string) ParsedCgroup {
	clean := "/" + strings.TrimPrefix(filepath.ToSlash(relPath), "/")
	if clean == "/" {
		return ParsedCgroup{NormalizedPath: "/", IsHostSlice: true}
	}

	parts := strings.Split(strings.TrimPrefix(clean, "/"), "/")
	out := ParsedCgroup{NormalizedPath: clean}

	kubepodsIdx := -1
	for i, seg := range parts {
		if strings.Contains(seg, "kubepods") {
			kubepodsIdx = i
			out.IsKubePod = true
		}
		if strings.HasPrefix(seg, "docker-") && strings.HasSuffix(seg, ".scope") {
			cid := strings.TrimSuffix(strings.TrimPrefix(seg, "docker-"), ".scope")
			if isHex64(cid) {
				// If a later segment enters kubelet/kubepods, this docker-<id>.scope is a kind node container.
				if i < len(parts)-1 {
					out.KindNodeDockerID = cid
				} else if !out.IsKubePod {
					out.ContainerID = cid
					out.Runtime = "docker"
				}
			}
		}
	}

	last := parts[len(parts)-1]
	if out.IsKubePod {
		for _, seg := range parts[kubepodsIdx:] {
			if m := podSliceRe.FindStringSubmatch(seg); len(m) == 2 {
				out.PodUID = normalizePodUID(m[1])
			} else if m := podCgroupRe.FindStringSubmatch(seg); len(m) == 2 {
				out.PodUID = normalizePodUID(m[1])
			}
		}

		// Inspect container segment inside kubepods: distinguish canonical container root from descendant sub-cgroups.
		for i := len(parts) - 1; i >= kubepodsIdx; i-- {
			seg := parts[i]
			var cid, rt string
			switch {
			case strings.HasPrefix(seg, "cri-containerd-") && strings.HasSuffix(seg, ".scope"):
				cand := strings.TrimSuffix(strings.TrimPrefix(seg, "cri-containerd-"), ".scope")
				if isHex64(cand) {
					cid = cand
					rt = "containerd"
				}
			case strings.HasPrefix(seg, "crio-") && strings.HasSuffix(seg, ".scope"):
				cand := strings.TrimSuffix(strings.TrimPrefix(seg, "crio-"), ".scope")
				if isHex64(cand) {
					cid = cand
					rt = "cri-o"
				}
			case strings.HasPrefix(seg, "docker-") && strings.HasSuffix(seg, ".scope"):
				cand := strings.TrimSuffix(strings.TrimPrefix(seg, "docker-"), ".scope")
				if isHex64(cand) {
					cid = cand
					rt = "docker"
				}
			case i == len(parts)-1 && isHex64(seg):
				cid = seg
				rt = "containerd"
			}
			if cid != "" {
				out.ContainerID = cid
				out.Runtime = rt
				out.CanonicalContainerPath = "/" + strings.Join(parts[:i+1], "/")
				if i == len(parts)-1 {
					out.IsCanonicalContainerRoot = true
				} else {
					out.IsDescendantSubCgroup = true
					out.SubCgroupRelPath = strings.Join(parts[i+1:], "/")
				}
				return out
			}
		}
		return out
	}

	// Inside a kind node container but NOT under kubepods (e.g., kubelet.service, containerd.service, init.scope)
	if out.KindNodeDockerID != "" {
		out.IsNodeInfra = true
		return out
	}

	// Host system / user slices outside Docker and Kubernetes containers
	if clean == "/init.scope" || clean == "/user.slice" || clean == "/system.slice" ||
		strings.HasPrefix(clean, "/user.slice/") ||
		(strings.HasPrefix(clean, "/system.slice/") && out.ContainerID == "" && !strings.HasPrefix(last, "docker-")) {
		out.IsHostSlice = true
	}

	return out
}

func normalizePodUID(raw string) string {
	s := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "_", "-")
	if uuid32NoDash.MatchString(s) {
		return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
	}
	return s
}

func isHex64(s string) bool {
	return hex64Re.MatchString(strings.ToLower(s))
}

// CgroupScanSnapshot captures live cgroup v2 inode mappings from a cgroup root.
// Canonical container cgroups (ByContainerID) are strictly separated from descendant sub-cgroups
// so neither container identity nor downstream resource measurement can be overwritten or double-counted.
type CgroupScanSnapshot struct {
	ByInode                  map[uint64]CgroupEntry
	ByContainerID            map[string]CgroupEntry   // Canonical container root ONLY
	DescendantsByContainerID map[string][]CgroupEntry // Nested child sub-cgroups under canonical container root
	HostInodes               map[uint64]CgroupEntry
	NodeInfraIno             map[uint64]CgroupEntry
}

// ScanCgroupTree walks cgroupRoot cleanly and builds inode <-> parsed cgroup maps.
// Canonical runtime container cgroups are never overwritten by nested descendant sub-cgroups.
func ScanCgroupTree(cgroupRoot string) (CgroupScanSnapshot, error) {
	snap := CgroupScanSnapshot{
		ByInode:                  make(map[uint64]CgroupEntry),
		ByContainerID:            make(map[string]CgroupEntry),
		DescendantsByContainerID: make(map[string][]CgroupEntry),
		HostInodes:               make(map[uint64]CgroupEntry),
		NodeInfraIno:             make(map[uint64]CgroupEntry),
	}

	if _, err := os.Stat(cgroupRoot); err != nil {
		return snap, err
	}

	err := filepath.WalkDir(cgroupRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// Skip transient disappearing cgroup directories gracefully.
			return nil
		}
		if !d.IsDir() {
			return nil
		}

		info, err := os.Stat(path)
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		ino := uint64(st.Ino)

		rel, err := filepath.Rel(cgroupRoot, path)
		if err != nil {
			return nil
		}
		if rel == "." {
			rel = "/"
		}

		parsed := ParseCgroupPath(rel)
		entry := CgroupEntry{Inode: ino, Parsed: parsed}
		snap.ByInode[ino] = entry

		if parsed.ContainerID != "" && parsed.IsKubePod {
			if parsed.IsCanonicalContainerRoot {
				snap.ByContainerID[parsed.ContainerID] = entry
			} else if parsed.IsDescendantSubCgroup {
				snap.DescendantsByContainerID[parsed.ContainerID] = append(snap.DescendantsByContainerID[parsed.ContainerID], entry)
			}
		} else if parsed.IsNodeInfra {
			snap.NodeInfraIno[ino] = entry
		} else if parsed.IsHostSlice && !parsed.IsKubePod && parsed.ContainerID == "" && parsed.KindNodeDockerID == "" {
			snap.HostInodes[ino] = entry
		}

		return nil
	})
	return snap, err
}
