package verify

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
)

const (
	cdhashBytes    = 20
	symlinkBytes   = 4096
	fileTypeMask   = 0o170000
	symlinkType    = 0o120000
	alternateFirst = 0x1000
	alternateLast  = 0x1004
	defaultWeight  = 1
)

// resourceRule is one CodeResources rule: files its pattern matches take its weight, and omit leaves them unsealed.
type resourceRule struct {
	pattern *regexp.Regexp
	weight  float64
	omit    bool
}

// resourceSeal says why the bundle's files are not the ones CodeResources seals, or returns empty when they are. It
// reads files2 with rules2, or files with rules when there is no files2. Every listed file must be present, unless
// optional, and match its hash, symlink target or nested code's cdhash; every other file must be omitted by its
// highest-weight matching rule, an omit rule winning a tie. The main executable, Info.plist, embedded.mobileprovision,
// _CodeSignature/ and the contents of nested code are sealed elsewhere.
func (a *archive) resourceSeal(data []byte, executable string) (string, error) {
	resources, err := decodeDictionary(data)
	if err != nil {
		return "_CodeSignature/CodeResources is not a property list", nil
	}
	entries, rulesValue, strong := resources["files2"], resources["rules2"], true
	if _, ok := entries.(map[string]any); !ok {
		entries, rulesValue, strong = resources["files"], resources["rules"], false
	}
	listed, _ := entries.(map[string]any)
	rules, reason := resourceRules(rulesValue)
	if reason != "" {
		return reason, nil
	}

	members := map[string]*zip.File{}
	folders := map[string]bool{}
	for _, entry := range a.files {
		name, inside := strings.CutPrefix(entry.Name, a.root)
		if !inside || name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		members[name] = entry
		for index := range len(name) {
			if name[index] == '/' {
				folders[name[:index]] = true
			}
		}
	}

	var nested []string
	for _, path := range slices.Sorted(maps.Keys(listed)) {
		entry, ok := listed[path].(map[string]any)
		if digest, legacy := listed[path].([]byte); legacy {
			entry, ok = map[string]any{"hash": digest}, true
		}
		if !ok || path == "" || strings.HasPrefix(path, "/") || slices.Contains(strings.Split(path, "/"), "..") {
			return fmt.Sprintf("CodeResources entry %s is malformed", path), nil
		}
		file, present := members[path]
		if !present && !folders[path] {
			if entry["optional"] == true {
				continue
			}
			return fmt.Sprintf("CodeResources seals %s, which is missing", path), nil
		}
		if cdhash, ok := entry["cdhash"]; ok {
			nested = append(nested, path+"/")
			if reason, err := a.nestedCode(members, path, cdhash); reason != "" || err != nil {
				return reason, err
			}
			continue
		}
		if !present {
			return fmt.Sprintf("CodeResources seals %s, which is not a file", path), nil
		}
		if target, ok := entry["symlink"]; ok {
			content, err := a.read(file.Name, symlinkBytes)
			if err != nil {
				return "", err
			}
			if text, ok := target.(string); !ok || !symlink(file) || string(content) != text {
				return "the code signature does not seal this symlink " + path, nil
			}
			continue
		}
		newHash, sealed := sha1.New, entry["hash"]
		if _, ok := entry["hash2"]; strong && ok {
			newHash, sealed = sha256.New, entry["hash2"]
		}
		expected, ok := sealed.([]byte)
		if !ok || symlink(file) {
			return "the code signature does not seal this " + path, nil
		}
		actual, err := fileDigest(file, newHash)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(actual, expected) {
			return "the code signature does not seal this " + path, nil
		}
	}

	for _, name := range slices.Sorted(maps.Keys(members)) {
		if _, ok := listed[name]; ok || name == executable || name == "Info.plist" || name == "embedded.mobileprovision" ||
			strings.HasPrefix(name, "_CodeSignature/") || slices.ContainsFunc(nested, func(prefix string) bool { return strings.HasPrefix(name, prefix) }) {
			continue
		}
		if !omitted(rules, name) {
			return name + " is not sealed by CodeResources", nil
		}
	}
	return "", nil
}

func resourceRules(value any) ([]resourceRule, string) {
	dictionary, _ := value.(map[string]any)
	rules := make([]resourceRule, 0, len(dictionary))
	for _, pattern := range slices.Sorted(maps.Keys(dictionary)) {
		options, ok := dictionary[pattern].(map[string]any)
		if dictionary[pattern] == true {
			options, ok = map[string]any{}, true
		}
		if !ok {
			continue
		}
		weight := float64(defaultWeight)
		if value, present := options["weight"]; present {
			switch number := value.(type) {
			case float64:
				weight = number
			case int64:
				weight = float64(number)
			case uint64:
				weight = float64(number)
			default:
				return nil, fmt.Sprintf("CodeResources rule %s has a weight that is not a number", pattern)
			}
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Sprintf("CodeResources rule %s is not a supported pattern", pattern)
		}
		rules = append(rules, resourceRule{pattern: compiled, weight: weight, omit: options["omit"] == true})
	}
	return rules, ""
}

func omitted(rules []resourceRule, path string) bool {
	var best *resourceRule
	for index := range rules {
		rule := &rules[index]
		if !rule.pattern.MatchString(path) {
			continue
		}
		if best == nil || rule.weight > best.weight || (rule.weight == best.weight && rule.omit && !best.omit) {
			best = rule
		}
	}
	return best != nil && best.omit
}

// nestedCode says why the nested code at path, a file or a bundle whose Info.plist names its executable, does not
// carry a code directory in its first slice that hashes to cdhash.
func (a *archive) nestedCode(members map[string]*zip.File, path string, cdhash any) (string, error) {
	executable := path
	if _, ok := members[path]; !ok {
		missing := fmt.Sprintf("CodeResources seals nested code %s, which has no executable", path)
		if _, ok := members[path+"/Info.plist"]; !ok {
			return missing, nil
		}
		dictionary, _, err := a.plist(a.root + path + "/")
		if err != nil {
			return fmt.Sprintf("%s/Info.plist is not a property list", path), nil
		}
		name, _ := dictionary["CFBundleExecutable"].(string)
		if _, ok := members[path+"/"+name]; name == "" || strings.Contains(name, "/") || !ok {
			return missing, nil
		}
		executable = path + "/" + name
	}
	mismatch := fmt.Sprintf("nested code %s does not match the cdhash CodeResources seals", path)
	expected, ok := cdhash.([]byte)
	if !ok {
		return mismatch, nil
	}
	reader, size, release, err := a.executable(a.root + executable)
	if err != nil {
		return "", err
	}
	defer release()
	found, err := signatures(reader, size, a.limits.signature, a.limits.architectures)
	if err != nil || !found[0].present || !slices.ContainsFunc(found[0].cdhashes, func(candidate []byte) bool { return bytes.Equal(candidate, expected) }) {
		return mismatch, nil
	}
	return "", nil
}

func symlink(file *zip.File) bool {
	return file.ExternalAttrs>>16&fileTypeMask == symlinkType
}

func fileDigest(file *zip.File, newHash func() hash.Hash) ([]byte, error) {
	reader, err := file.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrArchive, file.Name, err)
	}
	defer reader.Close()
	current := newHash()
	if _, err := io.Copy(current, archiveReader{reader}); err != nil {
		return nil, fmt.Errorf("%s: %w", file.Name, err)
	}
	return current.Sum(nil), nil
}

// cdhash is a code directory's hash under its own hash type, truncated as CodeResources and code requirements keep it.
func (d codeDirectory) cdhash() ([]byte, bool) {
	newHash, ok := hashes(d)
	if !ok {
		return nil, false
	}
	current := newHash()
	current.Write(d.raw)
	return current.Sum(nil)[:cdhashBytes], true
}
