package ci

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

var (
	// The release placeholder until pin-image.sh runs, then a digest.
	imageRef  = regexp.MustCompile(`^ghcr\.io/bpmforge/kryptkeeper-scan(:REPLACED_AT_RELEASE|@sha256:[0-9a-f]{64})$`)
	shaRef    = regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	yamlBlock = regexp.MustCompile("(?s)```yaml\n(.*?)```")
)

func read(t *testing.T, path ...string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parse(t *testing.T, name string, b []byte) yaml.Node {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return n
}

// yamlFiles returns every YAML document the wrappers ship: real files and the yaml blocks
// of the markdown docs, keyed by a name for failure messages.
func yamlFiles(t *testing.T) map[string][]byte {
	t.Helper()
	docs := map[string][]byte{
		"action.yml":        read(t, "github-action", "action.yml"),
		"gitlab":            read(t, "gitlab", "kryptkeeper-scan.gitlab-ci.yml"),
		".pre-commit-hooks": read(t, "..", "..", ".pre-commit-hooks.yaml"),
	}
	mds, err := filepath.Glob("*/*.md")
	if err != nil || len(mds) == 0 {
		t.Fatalf("no markdown docs found: %v", err)
	}
	for _, md := range mds {
		for i, m := range yamlBlock.FindAllSubmatch(read(t, md), -1) {
			docs[md+"#"+string(rune('0'+i))] = m[1]
		}
	}
	return docs
}

func TestAllYAMLParses(t *testing.T) {
	for name, b := range yamlFiles(t) {
		parse(t, name, b)
	}
}

func walk(n *yaml.Node, fn func(key string, v *yaml.Node)) {
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			walk(c, fn)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			fn(n.Content[i].Value, n.Content[i+1])
			walk(n.Content[i+1], fn)
		}
	}
}

func TestActionUsesPinnedBySHA(t *testing.T) {
	n := parse(t, "action.yml", read(t, "github-action", "action.yml"))
	count := 0
	walk(&n, func(k string, v *yaml.Node) {
		if k != "uses" {
			return
		}
		count++
		if !strings.HasPrefix(v.Value, "./") && !shaRef.MatchString(v.Value) {
			t.Errorf("uses %q is not pinned to a 40-hex commit SHA", v.Value)
		}
	})
	if count == 0 {
		t.Fatal("expected at least one uses:")
	}
}

func TestAPIKeyNeverAnInputOrEchoed(t *testing.T) {
	raw := string(read(t, "github-action", "action.yml"))
	var a struct {
		Inputs map[string]any `yaml:"inputs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	secretish := regexp.MustCompile(`(?i)key|token|secret|password`)
	for name := range a.Inputs {
		if secretish.MatchString(name) {
			t.Errorf("input %q looks like a credential; the key comes from the step environment only", name)
		}
	}
	if strings.Contains(raw, "secrets.") || strings.Contains(raw, "inputs.api") {
		t.Error("action.yml must not reference secrets or an api input")
	}
	// The key is passed to docker by name (-e NAME), never with a value, in every wrapper.
	withValue := regexp.MustCompile(`KRYPTKEEPER_SCAN_API_KEY\s*=`)
	echoed := regexp.MustCompile(`(?m)^\s*(echo|printf|cat|set -x).*KRYPTKEEPER_SCAN_API_KEY`)
	files, _ := filepath.Glob("*/*")
	for _, f := range files {
		if st, err := os.Stat(f); err != nil || st.IsDir() || strings.HasSuffix(f, "_test.go") {
			continue
		}
		b := string(read(t, f))
		if withValue.MatchString(b) {
			t.Errorf("%s assigns a value to KRYPTKEEPER_SCAN_API_KEY on a command line", f)
		}
		if echoed.MatchString(b) {
			t.Errorf("%s echoes KRYPTKEEPER_SCAN_API_KEY", f)
		}
	}
	if !strings.Contains(raw, "-e KRYPTKEEPER_SCAN_API_KEY)") {
		t.Error("action.yml must pass the key by name only")
	}
}

func TestActionRunsReadOnly(t *testing.T) {
	raw := string(read(t, "github-action", "action.yml"))
	for _, want := range []string{"--read-only", `/src:ro`, "--format sarif,cbom,text"} {
		if !strings.Contains(raw, want) {
			t.Errorf("action.yml missing %q", want)
		}
	}
	var a struct {
		Outputs map[string]any `yaml:"outputs"`
		Inputs  map[string]struct {
			Default string `yaml:"default"`
		} `yaml:"inputs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &a); err != nil {
		t.Fatal(err)
	}
	for _, o := range []string{"sarif", "cbom", "exit-code"} {
		if _, ok := a.Outputs[o]; !ok {
			t.Errorf("missing output %q", o)
		}
	}
	for _, i := range []string{"path", "fail-on", "profile", "config", "baseline", "upload", "hub-url", "default-branch", "image"} {
		if _, ok := a.Inputs[i]; !ok {
			t.Errorf("missing input %q", i)
		}
	}
	if !imageRef.MatchString(a.Inputs["image"].Default) {
		t.Errorf("image default = %q", a.Inputs["image"].Default)
	}
}

func TestPreCommitHook(t *testing.T) {
	var hooks []map[string]any
	if err := yaml.Unmarshal(read(t, "..", "..", ".pre-commit-hooks.yaml"), &hooks); err != nil {
		t.Fatal(err)
	}
	if len(hooks) != 1 {
		t.Fatalf("hooks = %d, want 1", len(hooks))
	}
	h := hooks[0]
	want := map[string]any{"id": "kryptkeeper-scan", "language": "docker_image", "pass_filenames": false, "always_run": true}
	for k, v := range want {
		if h[k] != v {
			t.Errorf("%s = %v, want %v", k, h[k], v)
		}
	}
	entry, _ := h["entry"].(string)
	if !strings.HasPrefix(entry, "ghcr.io/bpmforge/kryptkeeper-scan") || !strings.HasSuffix(entry, " code .") {
		t.Errorf("entry = %q", entry)
	}
	if !strings.Contains(h["description"].(string), "full scan") {
		t.Error("description must say the 1.4 hook is a full scan")
	}
}

func TestGitLabTemplate(t *testing.T) {
	var g map[string]any
	if err := yaml.Unmarshal(read(t, "gitlab", "kryptkeeper-scan.gitlab-ci.yml"), &g); err != nil {
		t.Fatal(err)
	}
	job, ok := g["kryptkeeper-scan"].(map[string]any)
	if !ok {
		t.Fatal("no kryptkeeper-scan job")
	}
	paths := job["artifacts"].(map[string]any)["paths"].([]any)
	got := map[any]bool{}
	for _, p := range paths {
		got[p] = true
	}
	for _, p := range []string{"kryptkeeper-scan.sarif", "kryptkeeper-scan.cdx.json"} {
		if !got[p] {
			t.Errorf("artifact %s missing", p)
		}
	}
	raw := string(read(t, "gitlab", "kryptkeeper-scan.gitlab-ci.yml"))
	for _, want := range []string{"--read-only", ":/src:ro", "-e KRYPTKEEPER_SCAN_API_KEY"} {
		if !strings.Contains(raw, want) {
			t.Errorf("gitlab template missing %q", want)
		}
	}
}

func TestCheckPinnedSelfTest(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	out, err := exec.Command(bash, "check-pinned.sh", "--self-test").CombinedOutput()
	if err != nil {
		t.Fatalf("self-test: %v\n%s", err, out)
	}
}

func TestSnippetsMentionRequiredFlags(t *testing.T) {
	for _, f := range []string{"jenkins", "azure-pipelines", "bitbucket-pipelines"} {
		b := string(read(t, "snippets", f+".md"))
		for _, want := range []string{"--read-only", ":ro", "sarif,cbom"} {
			if !strings.Contains(b, want) {
				t.Errorf("%s.md missing %q", f, want)
			}
		}
	}
}

// pin-image.sh rewrites every wrapper to one digest and leaves check-pinned
// green; run on a copy so the repository's placeholder stays.
func TestPinImage(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	root := t.TempDir()
	ci := filepath.Join(root, "integrations", "ci")
	if err := os.MkdirAll(filepath.Dir(ci), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", "-R", ".", ci).CombinedOutput(); err != nil {
		t.Fatalf("copy: %v %s", err, out)
	}
	hooks, err := os.ReadFile(filepath.Join("..", "..", ".pre-commit-hooks.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".pre-commit-hooks.yaml"), hooks, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(bash, filepath.Join(ci, "pin-image.sh"), "ghcr.io/bpmforge/kryptkeeper-scan:latest").CombinedOutput(); err == nil {
		t.Fatalf("a tag must be refused: %s", out)
	}
	ref := "ghcr.io/bpmforge/kryptkeeper-scan@sha256:" + strings.Repeat("b", 64)
	if out, err := exec.Command(bash, filepath.Join(ci, "pin-image.sh"), ref).CombinedOutput(); err != nil {
		t.Fatalf("pin: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(ci, "github-action", "action.yml"))
	if err != nil || !strings.Contains(string(b), "default: "+ref) {
		t.Fatalf("action.yml not pinned: %v", err)
	}
}
