package main

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// tinfoilConfig is the part of a measured tinfoil-config.yml the rules read.
type tinfoilConfig struct {
	Networks   map[string]network `yaml:"networks"`
	Containers []container        `yaml:"containers"`
}

type network struct {
	Egress string   `yaml:"egress"`
	Allow  []string `yaml:"allow"`
}

type container struct {
	Name     string   `yaml:"name"`
	Image    string   `yaml:"image"`
	Networks []string `yaml:"networks"`
	Keys     []string `yaml:"keys"`
	Secrets  []string `yaml:"secrets"`
	Command  []string `yaml:"command"`
	// Env is a list of one-key maps, or bare names that each container's
	// --variable fills.
	RawEnv []yaml.Node `yaml:"env"`

	env map[string]string
}

func parseConfig(raw []byte) (*tinfoilConfig, error) {
	var c tinfoilConfig
	if err := yaml.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	for i := range c.Containers {
		ct := &c.Containers[i]
		ct.env = map[string]string{}
		for _, n := range ct.RawEnv {
			switch n.Kind {
			case yaml.ScalarNode:
				ct.env[n.Value] = ""
			case yaml.MappingNode:
				for j := 0; j+1 < len(n.Content); j += 2 {
					ct.env[n.Content[j].Value] = n.Content[j+1].Value
				}
			default:
				return nil, fmt.Errorf("container %s: an env entry that is neither a name nor a map", ct.Name)
			}
		}
	}
	return &c, nil
}

func (c *tinfoilConfig) container(name string) *container {
	for i := range c.Containers {
		if c.Containers[i].Name == name {
			return &c.Containers[i]
		}
	}
	return nil
}

// flag is the value after the first "--name" in the command, and whether the
// flag is there at all.
func (ct *container) flag(name string) (string, bool) {
	i := slices.Index(ct.Command, name)
	if i < 0 {
		return "", false
	}
	if i+1 < len(ct.Command) && !strings.HasPrefix(ct.Command[i+1], "--") {
		return ct.Command[i+1], true
	}
	return "", true
}

func (ct *container) hasFlag(name string) bool {
	_, ok := ct.flag(name)
	return ok
}

var digestPinned = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// imageRepo is an image reference without its digest or tag.
func imageRepo(image string) string {
	if i := strings.Index(image, "@"); i >= 0 {
		image = image[:i]
	}
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image = image[:i]
	}
	return image
}

func imageDigest(image string) string {
	if i := strings.Index(image, "@sha256:"); i >= 0 {
		return image[i+len("@sha256:"):]
	}
	return ""
}
