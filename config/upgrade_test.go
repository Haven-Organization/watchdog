package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	up "go.mau.fi/util/configupgrade"
	"gopkg.in/yaml.v3"
)

func upgradeAndParse(t *testing.T, input string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	data, _, err := up.Do(path, true, Upgrader)
	if err != nil {
		t.Fatalf("upgrade failed: %v", err)
	}
	var cfg Config
	if err = yaml.Unmarshal(data, &cfg); err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(saved) != string(data) {
		t.Fatal("saved config differs from upgraded config")
	}
	return &cfg
}

func TestLocalServerNamesKeptOnUpgrade(t *testing.T) {
	input := strings.Replace(ExampleConfig, "local_server_names: []",
		"local_server_names:\n    - one.example\n    - two.example", 1)
	if input == ExampleConfig {
		t.Fatal("example config has no local_server_names line")
	}
	cfg := upgradeAndParse(t, input)
	if !slices.Equal(cfg.Meowlnir.LocalServerNames, []string{"one.example", "two.example"}) {
		t.Errorf("local_server_names = %v", cfg.Meowlnir.LocalServerNames)
	}
}

func TestLocalServerNamesAddedToOldConfig(t *testing.T) {
	// A config written before the option existed gets the default (empty) value.
	var lines []string
	for _, line := range strings.Split(ExampleConfig, "\n") {
		if !strings.Contains(line, "local_server_names") {
			lines = append(lines, line)
		}
	}
	cfg := upgradeAndParse(t, strings.Join(lines, "\n"))
	if len(cfg.Meowlnir.LocalServerNames) != 0 {
		t.Errorf("expected no local server names, got %v", cfg.Meowlnir.LocalServerNames)
	}
}

func TestQuietStartupKeptOnUpgrade(t *testing.T) {
	input := strings.Replace(ExampleConfig, "quiet_startup: false", "quiet_startup: true", 1)
	if input == ExampleConfig {
		t.Fatal("example config has no quiet_startup line")
	}
	if cfg := upgradeAndParse(t, input); !cfg.Meowlnir.QuietStartup {
		t.Error("quiet_startup was not kept")
	}
}

func TestListReadersKeptOnUpgrade(t *testing.T) {
	input := strings.Replace(ExampleConfig, "    list_readers: []", `    list_readers:
        - homeserver: https://hs.example
          access_token: secret
          rooms: ["#list:example.org"]
          poll_minutes: 7`, 1)
	if input == ExampleConfig {
		t.Fatal("example config has no list_readers line")
	}
	cfg := upgradeAndParse(t, input)
	if len(cfg.Meowlnir.ListReaders) != 1 {
		t.Fatalf("list_readers = %+v", cfg.Meowlnir.ListReaders)
	}
	lr := cfg.Meowlnir.ListReaders[0]
	if lr.Homeserver != "https://hs.example" || lr.AccessToken != "secret" || lr.PollMinutes != 7 ||
		len(lr.Rooms) != 1 || lr.Rooms[0] != "#list:example.org" {
		t.Errorf("list reader not kept: %+v", lr)
	}
}
