// Package detect finds cleanup candidates.
package detect

import "disksweep/internal/sys"

// Safety level of an item.
type Safety int

// Safety levels.
const (
	Safe Safety = iota
	Redownload
	DataLoss
	Disrupt
)

func (s Safety) String() string {
	return [...]string{"an toàn", "tải lại được", "MẤT DỮ LIỆU", "gián đoạn"}[s]
}

// MarshalText puts the Vietnamese name in JSON output.
func (s Safety) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Action kinds understood by the executor.
const (
	ActDelete  = "delete"      // remove Paths
	ActTemp    = "temp"        // remove old entries of Paths[0]
	ActTrash   = "trash"       // empty the folders in Paths
	ActCommand = "command"     // run Argv
	ActDocker  = "docker"      // run docker Argv in Distro (empty: this machine)
	ActCompact = "wsl-compact" // compact VHD of Distro
)

// Action tells the executor what to do.
type Action struct {
	Kind   string   `json:"kind"`
	Argv   []string `json:"argv,omitempty"`
	Distro string   `json:"distro,omitempty"`
	User   string   `json:"user,omitempty"`
	VHD    string   `json:"vhd,omitempty"`
}

// Execution order.
const (
	OrderFiles      = 10
	OrderSystem     = 15
	OrderContainers = 30
	OrderVolumes    = 31
	OrderImages     = 32
	OrderBuildCache = 33
	OrderCompact    = 90
)

// Sections of the list.
const (
	Smart = "smart"
	Big   = "big"
)

// Item is one cleanup candidate.
type Item struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Section    string   `json:"section"`
	Paths      []string `json:"paths,omitempty"`
	Commands   []string `json:"commands,omitempty"`
	Size       int64    `json:"size"`
	Safety     Safety   `json:"safety"`
	Note       string   `json:"note,omitempty"`
	NeedsAdmin bool     `json:"needsAdmin"`
	Order      int      `json:"order"`
	Protected  string   `json:"protected,omitempty"`
	Action     Action   `json:"action"`
	daemon     string   // docker daemon id, to drop duplicates
}

// SizeText is the human readable size.
func (i Item) SizeText() string { return sys.HumanSize(i.Size) }
