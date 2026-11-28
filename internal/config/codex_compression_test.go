package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/MoeForge/moego/json"
	"gopkg.in/yaml.v3"
)

func TestCodexConfigRequestCompressionMinBytes(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  *CodexConfig
		want int
	}{
		{name: "nil", want: 1024},
		{name: "zero", cfg: &CodexConfig{}, want: 1024},
		{name: "negative", cfg: &CodexConfig{UpstreamRequestCompressionMinBytes: -1}, want: 1024},
		{name: "explicit", cfg: &CodexConfig{UpstreamRequestCompressionMinBytes: 2048}, want: 2048},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.RequestCompressionMinBytes(); got != tt.want {
				t.Fatalf("RequestCompressionMinBytes()=%d, want %d", got, tt.want)
			}
		})
	}
}

func TestCodexConfigRequestCompressionSerialization(t *testing.T) {
	var cfg CodexConfig
	if cfg.UpstreamRequestCompression || cfg.UpstreamRequestCompressionSIWC {
		t.Fatal("request compression must default to disabled")
	}
	if errUnmarshal := yaml.Unmarshal([]byte("upstream-request-compression: true\nupstream-request-compression-siwc: true\nupstream-request-compression-min-bytes: 4096\n"), &cfg); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if !cfg.UpstreamRequestCompression || !cfg.UpstreamRequestCompressionSIWC || cfg.RequestCompressionMinBytes() != 4096 {
		t.Fatalf("unexpected YAML config: %+v", cfg)
	}
	data, errMarshal := json.Marshal(cfg)
	if errMarshal != nil {
		t.Fatal(errMarshal)
	}
	var values map[string]any
	if errUnmarshal := json.Unmarshal(data, &values); errUnmarshal != nil {
		t.Fatal(errUnmarshal)
	}
	if values["upstream-request-compression"] != true || values["upstream-request-compression-siwc"] != true || values["upstream-request-compression-min-bytes"] != float64(4096) {
		t.Fatalf("unexpected JSON: %s", data)
	}
}

func TestCodexConfigSIWCCompressionV8Aliases(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{
			name: "v8-canonical",
			raw:  "config-version: 8\nupstream:\n  codex:\n    upstream-request-compression-siwc: true\n",
			want: true,
		},
		{
			name: "v8-oauth-alias",
			raw:  "config-version: 8\noauth:\n  providers:\n    codex:\n      upstream-request-compression-siwc: true\n",
			want: true,
		},
		{
			name: "legacy-codex",
			raw:  "codex:\n  upstream-request-compression-siwc: true\n",
			want: true,
		},
		{
			name: "v8-default-false",
			raw:  "config-version: 8\nupstream:\n  codex:\n    upstream-request-compression: true\n",
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if errWrite := os.WriteFile(path, []byte(tc.raw), 0o600); errWrite != nil {
				t.Fatal(errWrite)
			}
			loaded, errLoad := LoadConfig(path)
			if errLoad != nil {
				t.Fatal(errLoad)
			}
			if loaded.Codex.UpstreamRequestCompressionSIWC != tc.want {
				t.Fatalf("UpstreamRequestCompressionSIWC=%v, want %v", loaded.Codex.UpstreamRequestCompressionSIWC, tc.want)
			}
		})
	}
}
