package demo_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDemoPreservesNonemptyOutput(t *testing.T) {
	for _, name := range []string{"existing.pem", ".hidden"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, name)
			if err := os.WriteFile(file, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command("sh", "../../docs/demo/run.sh", dir).CombinedOutput()
			if err == nil || !strings.Contains(string(out), "must be empty") {
				t.Fatalf("demo returned %v with output %s", err, out)
			}
			data, err := os.ReadFile(file)
			if err != nil || string(data) != "keep" {
				t.Fatalf("existing file changed: %q, %v", data, err)
			}
		})
	}
}
