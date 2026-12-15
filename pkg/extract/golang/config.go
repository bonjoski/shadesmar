package golang

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/bonjoski/shadesmar/pkg/graph"
)

const defaultConfigFile = ".shadesmar.yaml"

// ControlRule maps a function, package, or middleware pattern to a security control badge.
type ControlRule struct {
	Match string `yaml:"match"`
	Badge string `yaml:"badge"`
}

// SinkRule maps a custom function or package call pattern to one of the 6 SinkClass values.
type SinkRule struct {
	Match     string          `yaml:"match"`
	SinkClass graph.SinkClass `yaml:"sink_class"`
}

// Config configures optional repository-local control badges, custom sinks, and path ignores.
type Config struct {
	Controls []ControlRule `yaml:"controls"`
	Sinks    []SinkRule    `yaml:"sinks"`
	Ignore   []string      `yaml:"ignore"`
}

func loadConfig(root *os.Root, configPath string) (Config, error) {
	if root == nil {
		return Config{}, fmt.Errorf("repository root is nil")
	}
	explicit := strings.TrimSpace(configPath) != ""
	target := defaultConfigFile
	if explicit {
		target = filepath.Clean(configPath)
	}

	info, err := root.Lstat(target)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicit {
			return Config{}, nil
		}
		return Config{}, fmt.Errorf("stat config %q: %w", target, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return Config{}, fmt.Errorf("config %q must not be a symlink", target)
	}
	if !info.Mode().IsRegular() {
		return Config{}, fmt.Errorf("config %q must be a regular file", target)
	}
	if info.Size() > graph.MaxConfigBytes {
		return Config{}, fmt.Errorf("config %q size %d exceeds MaxConfigBytes (%d)", target, info.Size(), graph.MaxConfigBytes)
	}

	f, err := root.Open(target)
	if err != nil {
		return Config{}, fmt.Errorf("open config %q: %w", target, err)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, graph.MaxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read config %q: %w", target, err)
	}
	if int64(len(raw)) > graph.MaxConfigBytes {
		return Config{}, fmt.Errorf("config %q exceeds MaxConfigBytes (%d)", target, graph.MaxConfigBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return Config{}, nil
	}

	var cfg Config
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config %q: %w", target, err)
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Config{}, fmt.Errorf("config %q must contain a single YAML document", target)
	}

	if err := validateConfig(&cfg); err != nil {
		return Config{}, fmt.Errorf("validate config %q: %w", target, err)
	}
	return cfg, nil
}

func validateConfig(cfg *Config) error {
	for i, c := range cfg.Controls {
		if strings.TrimSpace(c.Match) == "" {
			return fmt.Errorf("controls[%d].match must not be empty", i)
		}
		if strings.TrimSpace(c.Badge) == "" {
			return fmt.Errorf("controls[%d].badge must not be empty", i)
		}
	}
	for i, s := range cfg.Sinks {
		if strings.TrimSpace(s.Match) == "" {
			return fmt.Errorf("sinks[%d].match must not be empty", i)
		}
		if !s.SinkClass.Valid() {
			return fmt.Errorf("sinks[%d].sink_class %q is invalid", i, s.SinkClass)
		}
	}
	for i, p := range cfg.Ignore {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			return fmt.Errorf("ignore[%d] must not be empty", i)
		}
		if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
			return fmt.Errorf("ignore[%d] %q must be repository-relative", i, p)
		}
		slash := filepath.ToSlash(filepath.Clean(trimmed))
		if slash == ".." || strings.HasPrefix(slash, "../") {
			return fmt.Errorf("ignore[%d] %q escapes repository root", i, p)
		}
		cfg.Ignore[i] = strings.TrimSuffix(slash, "/")
	}
	return nil
}
