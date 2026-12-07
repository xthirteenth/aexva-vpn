package nodeagent_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCaddyPolkitAllowsOneUnit(t *testing.T) {
	body, err := os.ReadFile(filepath.Join(moduleRoot(t), "deploy", "polkit", "49-aexva-caddy.rules"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	if !strings.Contains(text, `subject.user !== "aexva"`) || !strings.Contains(text, `unit !== "caddy-naive.service"`) {
		t.Fatal("polkit rule is not limited to aexva and caddy-naive.service")
	}
	if strings.Contains(text, "NOPASSWD") || strings.Contains(text, "sudo") {
		t.Fatal("polkit rule grants a shell privilege")
	}
}
