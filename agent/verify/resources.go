package verify

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"debug/macho"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"regexp"
	"slices"
	"sort"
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
	maximumNesting = 8
)

// sealWork counts the rule pattern matches one verification spends, so a hostile CodeResources cannot make it match
// files against rules without end.
type sealWork struct {
	matches int
	limit   int
}

func (w *sealWork) spend(count int) bool {
	w.matches += count
	return w.matches <= w.limit
}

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
// _CodeSignature/ and the contents of nested code are sealed elsewhere. root is the bundle's path in the archive,
// ending in "/", and data its CodeResources, nil when it has none.
func (a *archive) resourceSeal(root string, data []byte, executable string, depth int, work *sealWork) (string, error) {
	resources := map[string]any{}
	if data != nil {
		var err error
		if resources, err = decodeDictionary(data); err != nil {
			return "_CodeSignature/CodeResources is not a property list", nil
		}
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
	for _, full := range a.names[sort.SearchStrings(a.names, root):] {
		name, inside := strings.CutPrefix(full, root)
		if !inside {
			break
		}
		if name == "" || strings.HasSuffix(name, "/") {
			continue
		}
		members[name] = a.entries[full]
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
			if reason, err := a.nestedCode(root, members, path, cdhash, depth, work); reason != "" || err != nil {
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
		if !work.spend(len(rules)) {
			return fmt.Sprintf("CodeResources rules need more than %d pattern matches", work.limit), nil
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

// nestedCode says why the nested code at path, a file or a bundle whose Info.plist names its executable, is not the
// code CodeResources seals: it must be thin, since a cdhash seals one slice, its code directory whose cdhash is the
// sealed one must hash its code pages and seal its Info.plist, CodeResources and blobs, and a bundle's files must be the
// ones its CodeResources seals.
func (a *archive) nestedCode(root string, members map[string]*zip.File, path string, cdhash any, depth int, work *sealWork) (string, error) {
	if depth >= maximumNesting {
		return fmt.Sprintf("nested code %s is nested more than %d levels deep", path, maximumNesting), nil
	}
	bundle := root + path + "/"
	executable := path
	var info []byte
	if _, ok := members[path]; !ok {
		missing := fmt.Sprintf("CodeResources seals nested code %s, which has no executable", path)
		if _, ok := members[path+"/Info.plist"]; !ok {
			return missing, nil
		}
		dictionary, data, err := a.plist(bundle)
		if err != nil {
			return "", err
		}
		name, _ := dictionary["CFBundleExecutable"].(string)
		if _, ok := members[path+"/"+name]; name == "" || strings.Contains(name, "/") || !ok {
			return missing, nil
		}
		executable, info = path+"/"+name, data
	}
	mismatch := fmt.Sprintf("nested code %s does not match the cdhash CodeResources seals", path)
	expected, ok := cdhash.([]byte)
	if !ok {
		return mismatch, nil
	}
	reader, size, release, err := a.executable(root + executable)
	if err != nil {
		return "", err
	}
	defer release()
	found, err := signatures(reader, size, a.limits.signature, a.limits.architectures)
	if err != nil {
		return "", fmt.Errorf("%w: nested code %s: %w", ErrExecutable, path, err)
	}
	if len(found) != 1 {
		return fmt.Sprintf("nested code %s is a universal binary of %d slices, and CodeResources seals only one", path, len(found)), nil
	}
	index := slices.IndexFunc(found[0].directories, func(directory codeDirectory) bool {
		candidate, ok := directory.cdhash()
		return ok && bytes.Equal(candidate, expected)
	})
	if index < 0 {
		return mismatch, nil
	}
	directory := found[0].directories[index]
	slice, sliceSize, err := firstSlice(reader, size)
	if err != nil {
		return "", fmt.Errorf("%w: nested code %s: %w", ErrExecutable, path, err)
	}
	reason, err := codePages(slice, sliceSize, directory)
	if err != nil {
		return "", fmt.Errorf("%w: nested code %s: %w", ErrArchive, path, err)
	}
	var resources []byte
	if info != nil {
		resources, err = a.read(bundle+"_CodeSignature/CodeResources", a.limits.resources)
		if errors.Is(err, fs.ErrNotExist) {
			resources = nil
		} else if err != nil {
			return "", err
		}
	}
	if reason == "" {
		found[0].directory = &directory
		reason = sealedFiles(found[0], info, resources)
	}
	if reason != "" {
		return fmt.Sprintf("nested code %s: %s", path, reason), nil
	}
	if info == nil {
		return "", nil
	}
	reason, err = a.resourceSeal(bundle, resources, strings.TrimPrefix(executable, path+"/"), depth+1, work)
	if reason != "" {
		reason = fmt.Sprintf("nested code %s: %s", path, reason)
	}
	return reason, err
}

// firstSlice returns the first slice of a universal Mach-O executable, or the whole of a thin one.
func firstSlice(reader io.ReaderAt, size int64) (io.ReaderAt, int64, error) {
	fat, err := macho.NewFatFile(reader)
	if errors.Is(err, macho.ErrNotFat) {
		return reader, size, nil
	}
	if err != nil {
		return nil, 0, err
	}
	if len(fat.Arches) == 0 {
		return nil, 0, errors.New("universal binary has no slices")
	}
	first := fat.Arches[0]
	return io.NewSectionReader(reader, int64(first.Offset), int64(first.Size)), int64(first.Size), nil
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
