// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package rules is the scanner's rule model: embedded YAML files, one shared
// ruleset_version, strict parsing (an unknown key is an error, so a typo in a
// rule never silently disables it).
package rules

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"

	"embed"

	"gopkg.in/yaml.v3"
)

//go:embed *.yaml
var embedded embed.FS

// Severities lowest to highest.
var Severities = []string{"info", "low", "medium", "high", "critical"}

// SeverityRank returns the position of a severity word, or -1 if unknown.
func SeverityRank(s string) int {
	for i, w := range Severities {
		if w == s {
			return i
		}
	}
	return -1
}

// Fix kinds: the safe cases only (D-348). Changing a hash or cipher changes
// stored data and wire formats, so it is never offered.
var fixKinds = map[string]bool{"tls_min_version": true, "remove_verify_bypass": true, "kdf_iterations": true}

// Conditions the engine can judge.
const (
	ConditionBelowFloor        = "below_floor"
	ConditionQuantumVulnerable = "quantum_vulnerable"
)

var conditions = map[string]bool{ConditionBelowFloor: true, ConditionQuantumVulnerable: true}

var (
	idPattern   = regexp.MustCompile(`^KK\d{4}$`)
	confidences = map[string]bool{"high": true, "medium": true, "low": true}
)

// Fix is an optional safe SARIF fix suggestion.
type Fix struct {
	Kind string `yaml:"kind"`
}

// Rule is one detection rule. Detectors interpret its patterns.
type Rule struct {
	ID         string            `yaml:"id"`
	Code       string            `yaml:"code"`
	Languages  []string          `yaml:"languages"`
	Severity   string            `yaml:"severity"`
	Confidence string            `yaml:"confidence"`
	Title      string            `yaml:"title"`
	Message    string            `yaml:"message"`
	Guidance   map[string]string `yaml:"guidance"`
	References []string          `yaml:"references"`
	Fix        *Fix              `yaml:"fix"`
	// Condition, when set, is judged by the engine with cryptopolicy on the
	// hit's algorithm and parameters, so a rule means the same thing in a
	// pull request as in a KMS (D-338): below_floor fires only when the
	// profile refuses the algorithm; quantum_vulnerable only for algorithms a
	// quantum computer breaks. A hit the policy cannot classify never fires a
	// condition rule (it stays a usage with algorithm unknown).
	Condition string    `yaml:"condition"`
	Patterns  []Pattern `yaml:"patterns"`
}

// Transforms say how a string argument names an algorithm (W42-04).
var transforms = map[string]bool{"jca": true, "openssl": true, "dotnet": true, "python_mode": true}

// Pattern is one backend-neutral matcher. Exactly one of Import, Call, Field,
// Const, Literal, New, Method, Kwarg and ObjectKey names what to look for; the other fields say what a match
// means and what else must hold. A detector interprets it for its language, so
// a rule survives a change of parser (W42-03, W42-04).
type Pattern struct {
	// Import is an import path; it fires on the import itself.
	Import string `yaml:"import"`
	// Call is "<import path>.<Func>", a package function. A trailing * in
	// Func matches any suffix.
	Call string `yaml:"call"`
	// Field is "<import path>.<Type>.<Field>": a composite-literal key or an
	// assignment x.Field = v.
	Field string `yaml:"field"`
	// Const is "<import path>.<Name>", used anywhere as a value.
	Const string `yaml:"const"`
	// Literal names a literal table (W42-07 fills these in).
	Literal string `yaml:"literal"`
	// New is "<qualified type>": a constructor call (Java new, C# new).
	New string `yaml:"new"`
	// Method is "<qualified type>#<method>": an instance method called on a
	// local variable that was assigned from a call or constructor of that type
	// in the same function. A trailing * in method matches any suffix.
	Method string `yaml:"method"`
	// Kwarg is "<call>(<name>)": a keyword argument by name on a call to <call>
	// (a dotted path, or <type>#<method>; a trailing * matches any suffix).
	// Equals is the argument's literal text.
	Kwarg string `yaml:"kwarg"`
	// ObjectKey is an object-literal key anywhere in the file (JavaScript);
	// Equals is the value's literal text.
	ObjectKey string `yaml:"object_key"`

	Algorithm string `yaml:"algorithm"`
	Mode      string `yaml:"mode"`
	Curve     string `yaml:"curve"`
	// BitsArg is the 0-based argument whose constant value is the key size.
	BitsArg *int `yaml:"bits_arg"`
	// AlgorithmArg is the argument whose string constant names the algorithm
	// or transformation.
	AlgorithmArg *int `yaml:"algorithm_arg"`
	// Transform says how to read that string: jca ("AES/ECB/PKCS5Padding",
	// "SHA-1", "SHA1withRSA"), openssl ("aes-128-ecb", "des-ede3-cbc"),
	// dotnet ("HashAlgorithmName.MD5", "MD5") or python_mode ("AES.MODE_ECB").
	// With a transform, a static Algorithm or Mode is a filter: the pattern
	// fires only when the parsed value equals it (case-insensitively). Without
	// a static value the parsed one is reported.
	Transform string `yaml:"transform"`
	// ArgName is the keyword name (Python) of the argument that bits_arg,
	// int_arg, literal_arg or algorithm_arg selects by position; either form
	// satisfies the pattern. Valid with exactly one of them.
	ArgName string `yaml:"arg_name"`
	// Except is "name=value": a call that passes that keyword argument is not
	// a hit (hashlib.md5(usedforsecurity=False)).
	Except string `yaml:"except"`

	// LiteralArg makes the pattern fire only when that argument is a
	// compile-time constant.
	LiteralArg *int `yaml:"literal_arg"`
	// Equals is the constant text a Field, Const, Kwarg or ObjectKey value
	// must have.
	Equals string `yaml:"equals"`
	// In lists the qualified constants or literals a Field value must be one of.
	In []string `yaml:"in"`
	// IntArg with Below fires only when that argument is an integer constant
	// under Below. An unresolved value never fires.
	IntArg *int `yaml:"int_arg"`
	Below  int  `yaml:"below"`
	// InertIn is a qualified constructor or call such that a hit passed as an
	// argument to it, where every other argument is an integer literal, is a
	// value object with dummy contents and not a key or a use: the curve in
	// EllipticCurvePublicNumbers(1, 2, SECP192R1()).
	InertIn string `yaml:"inert_in"`
	// AssignTo is an RE2 expression on the identifier the result, or the byte
	// slice filled, is assigned to. It is matched against each word of the
	// identifier (split at underscores and camelCase humps) and must match a
	// whole word, so "keystore", "native" and "alterNonceIdx" are not secret
	// material while "sessionKey" and "iv_bytes" are.
	AssignTo string `yaml:"assign_to"`

	assignRE *regexp.Regexp
}

// AssignMatches reports whether name satisfies AssignTo. It is true when the
// pattern has no AssignTo.
func (p *Pattern) AssignMatches(name string) bool {
	if p.assignRE == nil {
		return true
	}
	words := identWords(name)
	for _, w := range words {
		if sizeWords[w] {
			return false // a position, length or count is not the secret itself
		}
	}
	for _, w := range words {
		if p.wholeMatch(w) {
			return true
		}
		// Lower-case compounds ("privkey", "aeskey", "sessiontoken") end in
		// the secret word. Two-letter tails are not tried: "native" ends in iv.
		if !notSecretWords[w] {
			for i := 1; i+3 <= len(w); i++ {
				if p.wholeMatch(w[i:]) {
					return true
				}
			}
		}
	}
	return false
}

func (p *Pattern) wholeMatch(w string) bool {
	loc := p.assignRE.FindStringIndex(w)
	return loc != nil && loc[0] == 0 && loc[1] == len(w)
}

// notSecretWords end in a secret word by accident.
var notSecretWords = map[string]bool{"monkey": true, "donkey": true, "turkey": true, "hockey": true, "jockey": true, "whiskey": true, "hotkey": true, "hotkeys": true}

// sizeWords mark an identifier that holds a position, length or count.
var sizeWords = map[string]bool{
	"idx": true, "index": true, "indices": true, "len": true, "length": true, "size": true,
	"count": true, "num": true, "pos": true, "position": true, "offset": true, "off": true,
}

// identWords splits an identifier into lower-case words at non-alphanumerics
// and camelCase humps: "sessionKey" and "IVSpec" give [session key] and [iv spec].
func identWords(s string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	r := []rune(s)
	for i, c := range r {
		lower := c >= 'a' && c <= 'z'
		upper := c >= 'A' && c <= 'Z'
		digit := c >= '0' && c <= '9'
		if !lower && !upper && !digit {
			flush()
			continue
		}
		if upper && len(cur) > 0 {
			prev := r[i-1]
			nextLower := i+1 < len(r) && r[i+1] >= 'a' && r[i+1] <= 'z'
			if prev >= 'a' && prev <= 'z' || prev >= '0' && prev <= '9' || prev >= 'A' && prev <= 'Z' && nextLower {
				flush()
			}
		}
		cur = append(cur, c)
	}
	flush()
	return words
}

// Kind returns which matcher the pattern uses: "import", "call", "field",
// "const", "literal", "new", "method", "kwarg" or "object_key".
func (p *Pattern) Kind() string {
	switch {
	case p.New != "":
		return "new"
	case p.Method != "":
		return "method"
	case p.Kwarg != "":
		return "kwarg"
	case p.ObjectKey != "":
		return "object_key"
	case p.Import != "":
		return "import"
	case p.Call != "":
		return "call"
	case p.Field != "":
		return "field"
	case p.Const != "":
		return "const"
	case p.Literal != "":
		return "literal"
	}
	return ""
}

func (p *Pattern) validate() error {
	n := 0
	for _, s := range []string{p.Import, p.Call, p.Field, p.Const, p.Literal, p.New, p.Method, p.Kwarg, p.ObjectKey} {
		if s != "" {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("a pattern needs exactly one of import, call, field, const, literal, new, method, kwarg, object_key (has %d)", n)
	}
	selectors := 0
	for _, a := range []*int{p.BitsArg, p.AlgorithmArg, p.LiteralArg, p.IntArg} {
		if a != nil {
			selectors++
			if *a < 0 {
				return errors.New("argument indexes are 0-based and not negative")
			}
		}
	}
	valued := p.Field != "" || p.Const != "" || p.Kwarg != "" || p.ObjectKey != ""
	switch {
	case p.IntArg != nil && p.Below <= 0:
		return errors.New("int_arg needs below")
	case p.IntArg == nil && p.Below != 0:
		return errors.New("below needs int_arg")
	case (p.Equals != "" || len(p.In) > 0) && !valued:
		return errors.New("equals and in apply to field, const, kwarg and object_key patterns")
	case len(p.In) > 0 && p.Field == "" && p.Const == "":
		return errors.New("in applies to field and const patterns")
	case p.Field != "" && strings.Count(p.Field, ".") < 2:
		return fmt.Errorf("field %q is not <import path>.<Type>.<Field>", p.Field)
	case p.Method != "" && !validMethod(p.Method):
		return fmt.Errorf("method %q is not <qualified type>#<method>", p.Method)
	case p.Kwarg != "" && !validKwarg(p.Kwarg):
		return fmt.Errorf("kwarg %q is not <call>(<name>)", p.Kwarg)
	case p.Transform != "" && !transforms[p.Transform]:
		return fmt.Errorf("unknown transform %q", p.Transform)
	case p.Transform != "" && p.AlgorithmArg == nil:
		return errors.New("transform needs algorithm_arg")
	case p.ArgName != "" && selectors != 1:
		return errors.New("arg_name needs exactly one of bits_arg, int_arg, literal_arg, algorithm_arg")
	case p.Except != "" && !validExcept(p.Except):
		return fmt.Errorf("except %q is not name=value", p.Except)
	case p.Except != "" && p.Call == "" && p.Method == "" && p.New == "":
		return errors.New("except applies to call, method and new patterns")
	}
	if p.AssignTo != "" {
		re, err := regexp.Compile(p.AssignTo)
		if err != nil {
			return fmt.Errorf("assign_to: %w", err)
		}
		p.assignRE = re
	}
	return nil
}

func validExcept(s string) bool {
	n, _, ok := strings.Cut(s, "=")
	return ok && n != ""
}

func validMethod(s string) bool {
	t, m, ok := strings.Cut(s, "#")
	return ok && t != "" && m != "" && !strings.Contains(m, "#")
}

func validKwarg(s string) bool {
	call, rest, ok := strings.Cut(s, "(")
	name, tail, closed := strings.Cut(rest, ")")
	return ok && closed && tail == "" && call != "" && name != "" && !strings.ContainsAny(name, "(*")
}

// MethodParts splits a Method pattern into its type and method name.
func (p *Pattern) MethodParts() (typ, method string) {
	typ, method, _ = strings.Cut(p.Method, "#")
	return typ, method
}

// KwargParts splits a Kwarg pattern into its call target and keyword name.
func (p *Pattern) KwargParts() (call, name string) {
	call, rest, _ := strings.Cut(p.Kwarg, "(")
	name, _, _ = strings.Cut(rest, ")")
	return call, name
}

// ExceptParts splits Except into keyword and literal text.
func (p *Pattern) ExceptParts() (name, value string) {
	name, value, _ = strings.Cut(p.Except, "=")
	return name, value
}

// GuidanceFor returns the guidance for a language, falling back to "default".
func (r *Rule) GuidanceFor(lang string) string {
	if g, ok := r.Guidance[lang]; ok {
		return g
	}
	return r.Guidance["default"]
}

// AppliesTo reports whether the rule covers a language ("any" covers all).
func (r *Rule) AppliesTo(lang string) bool {
	for _, l := range r.Languages {
		if l == "any" || l == lang {
			return true
		}
	}
	return false
}

type file struct {
	RulesetVersion string `yaml:"ruleset_version"`
	Rules          []Rule `yaml:"rules"`
}

// Set is a validated collection of rules.
type Set struct {
	RulesetVersion string
	Rules          []Rule
	byID           map[string]*Rule
}

// ByID returns a rule by its KKnnnn id.
func (s *Set) ByID(id string) (*Rule, bool) {
	r, ok := s.byID[id]
	return r, ok
}

// Load reads the embedded rules.
func Load() (*Set, error) { return LoadFS(embedded) }

// LoadFS reads every top-level *.yaml file in fsys. Files are read in name
// order so a failure is reproducible.
func LoadFS(fsys fs.FS) (*Set, error) {
	names, err := fs.Glob(fsys, "*.yaml")
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, errors.New("rules: no rule files")
	}
	s := &Set{byID: map[string]*Rule{}}
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return nil, fmt.Errorf("rules: %s: %w", n, err)
		}
		if err := s.add(n, b); err != nil {
			return nil, err
		}
	}
	for i := range s.Rules {
		s.byID[s.Rules[i].ID] = &s.Rules[i]
	}
	return s, nil
}

func (s *Set) add(name string, b []byte) error {
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("rules: %s: %w", name, err)
	}
	if f.RulesetVersion == "" {
		return fmt.Errorf("rules: %s: missing ruleset_version", name)
	}
	if s.RulesetVersion != "" && s.RulesetVersion != f.RulesetVersion {
		return fmt.Errorf("rules: %s: ruleset_version %q disagrees with %q", name, f.RulesetVersion, s.RulesetVersion)
	}
	s.RulesetVersion = f.RulesetVersion
	for i := range f.Rules {
		r := &f.Rules[i]
		if err := r.validate(); err != nil {
			return fmt.Errorf("rules: %s: %w", name, err)
		}
		for j := range s.Rules {
			if s.Rules[j].ID == r.ID {
				return fmt.Errorf("rules: %s: duplicate rule id %s", name, r.ID)
			}
		}
		s.Rules = append(s.Rules, *r)
	}
	return nil
}

func (r *Rule) validate() error {
	switch {
	case !idPattern.MatchString(r.ID):
		return fmt.Errorf("rule id %q is not KKnnnn", r.ID)
	case !strings.HasPrefix(r.Code, "code.") || len(r.Code) == len("code."):
		return fmt.Errorf("%s: code %q must start with code.", r.ID, r.Code)
	case len(r.Languages) == 0:
		return fmt.Errorf("%s: languages is empty", r.ID)
	case SeverityRank(r.Severity) < 0:
		return fmt.Errorf("%s: unknown severity %q", r.ID, r.Severity)
	case !confidences[r.Confidence]:
		return fmt.Errorf("%s: unknown confidence %q", r.ID, r.Confidence)
	case strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.Message) == "":
		return fmt.Errorf("%s: title and message are required", r.ID)
	case r.Condition != "" && !conditions[r.Condition]:
		return fmt.Errorf("%s: unknown condition %q", r.ID, r.Condition)
	case r.Fix != nil && !fixKinds[r.Fix.Kind]:
		return fmt.Errorf("%s: unknown fix kind %q", r.ID, r.Fix.Kind)
	}
	for i := range r.Patterns {
		if err := r.Patterns[i].validate(); err != nil {
			return fmt.Errorf("%s: pattern %d: %w", r.ID, i+1, err)
		}
	}
	return nil
}
