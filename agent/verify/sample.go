package verify

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Spec describes a synthetic IPA, signed with SampleCertificate. With no option set, IPA accepts it for an Expected
// holding the same identifier, versions and team, Profile as the profile for that identifier, and SampleCertificate as
// a signer, either in Signers or in that profile's DeveloperCertificates. Each option breaks it one way.
type Spec struct {
	Identifier  string
	VersionName string
	VersionCode string
	TeamID      string
	// Profile is written verbatim as embedded.mobileprovision; nil omits it.
	Profile []byte
	// Entitlements are signed into the executable; nil signs the application and team identifiers.
	Entitlements map[string]any
	// XML writes Info.plist as an XML property list instead of the binary one Xcode produces.
	XML bool
	// Universal writes an arm64 and x86_64 executable instead of a thin arm64 one.
	Universal bool
	// AdHoc flags every code directory ad hoc, names no team and leaves the CMS blob empty.
	AdHoc bool
	// EmptyCMS leaves the CMS blob empty, as only an ad hoc signature does.
	EmptyCMS bool
	// ForgeCMS writes a placeholder that is not a CMS signature into the CMS blob.
	ForgeCMS bool
	// Unsigned writes an executable without LC_CODE_SIGNATURE.
	Unsigned bool
	// ExtraApp adds a second Payload/*.app.
	ExtraApp bool
	// Files are extra files of the bundle by path inside the .app, written and sealed in CodeResources.
	Files map[string][]byte
}

const (
	sampleName           = "App"
	sampleRoot           = "Payload/" + sampleName + ".app/"
	machHeaderSize       = 32
	codeSignatureSize    = 16
	codeDirectoryVersion = 0x20400
	codeDirectorySize    = 88
	universalAlignment   = 14
)

var sampleModified = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// sampleSeed derives the sample signer's Ed25519 key, so every sample carries the same certificate and signature bytes.
var sampleSeed = sha256.Sum256([]byte("appwrite distribution sample signer, test only"))

var sampleSigner = sync.OnceValues(func() ([]byte, error) {
	key := ed25519.NewKeyFromSeed(sampleSeed[:])
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Appwrite Distribution Sample Signer (TEST ONLY)"},
		NotBefore:    sampleModified,
		NotAfter:     sampleModified.AddDate(20, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	return x509.CreateCertificate(nil, template, template, key.Public(), key)
})

// SampleCertificate returns the DER certificate Sample signs with: a self-signed Ed25519 certificate no real profile
// lists, which only drills and tests trust.
func SampleCertificate() ([]byte, error) {
	return sampleSigner()
}

type architecture struct {
	cpu     uint32
	subtype uint32
}

type machOImage struct {
	target architecture
	data   []byte
}

var (
	arm64 = architecture{cpu: 0x0100000C}
	amd64 = architecture{cpu: 0x01000007, subtype: 3}
)

// Sample writes a synthetic IPA to path. Its bytes depend only on spec.
func Sample(path string, spec Spec) (err error) {
	entries, err := sampleEntries(spec)
	if err != nil {
		return err
	}
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := file.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			os.Remove(path)
		}
	}()
	writer := zip.NewWriter(file)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate, Modified: sampleModified}
		header.SetMode(entry.mode)
		if entry.mode.IsDir() {
			header.Method = zip.Store
		}
		target, err := writer.CreateHeader(header)
		if err != nil {
			return err
		}
		if _, err := target.Write(entry.data); err != nil {
			return err
		}
	}
	return writer.Close()
}

type sampleEntry struct {
	name string
	mode fs.FileMode
	data []byte
}

func sampleEntries(spec Spec) ([]sampleEntry, error) {
	seal, err := sampleSeal(spec)
	if err != nil {
		return nil, err
	}
	entries := []sampleEntry{
		{name: "Payload/", mode: fs.ModeDir | 0o755},
		{name: sampleRoot, mode: fs.ModeDir | 0o755},
		{name: sampleRoot + "_CodeSignature/", mode: fs.ModeDir | 0o755},
		{name: sampleRoot + "_CodeSignature/CodeResources", mode: 0o644, data: seal.resources},
		{name: sampleRoot + "Info.plist", mode: 0o644, data: seal.info},
	}
	for _, file := range seal.files {
		entries = append(entries, sampleEntry{name: sampleRoot + file.name, mode: file.mode, data: file.data})
	}
	executable, err := sampleExecutable(spec, seal)
	if err != nil {
		return nil, err
	}
	entries = append(entries, sampleEntry{name: sampleRoot + sampleName, mode: 0o755, data: executable})
	if spec.Profile != nil {
		entries = append(entries, sampleEntry{name: sampleRoot + "embedded.mobileprovision", mode: 0o644, data: spec.Profile})
	}
	if spec.ExtraApp {
		entries = append(entries,
			sampleEntry{name: "Payload/Extra.app/", mode: fs.ModeDir | 0o755},
			sampleEntry{name: "Payload/Extra.app/Info.plist", mode: 0o644, data: seal.info},
		)
	}
	return entries, nil
}

// sampleSeal returns the Info.plist, CodeResources and entitlements a sample's code signature seals, and the bundle
// files CodeResources seals: resources, an optional one, a symlink, a nested framework and spec.Files.
func sampleSeal(spec Spec) (sealed, error) {
	info := map[string]any{
		"CFBundleIdentifier":         spec.Identifier,
		"CFBundleShortVersionString": spec.VersionName,
		"CFBundleVersion":            spec.VersionCode,
		"CFBundleExecutable":         sampleName,
		"CFBundleName":               sampleName,
		"CFBundlePackageType":        "APPL",
		"CFBundleSupportedPlatforms": []any{"iPhoneOS"},
		"MinimumOSVersion":           "16.0",
	}
	encode := encodeBinary
	if spec.XML {
		encode = encodeXML
	}
	infoData, err := encode(info)
	if err != nil {
		return sealed{}, err
	}
	entitlements := spec.Entitlements
	if entitlements == nil {
		entitlements = map[string]any{
			"application-identifier":              spec.TeamID + "." + spec.Identifier,
			"com.apple.developer.team-identifier": spec.TeamID,
			"get-task-allow":                      false,
		}
	}
	entitlementsData, err := encodeXML(entitlements)
	if err != nil {
		return sealed{}, err
	}
	files, err := sampleFiles(spec)
	if err != nil {
		return sealed{}, err
	}
	sealedFiles := append([]sampleEntry{{name: "Info.plist", mode: 0o644, data: infoData}}, files...)
	if spec.Profile != nil {
		sealedFiles = append(sealedFiles, sampleEntry{name: "embedded.mobileprovision", mode: 0o644, data: spec.Profile})
	}
	resources, err := sampleResources(sealedFiles)
	if err != nil {
		return sealed{}, err
	}
	return sealed{info: infoData, resources: resources, entitlements: entitlementsData, files: files}, nil
}

// Bundle files every sample carries besides Info.plist, the executable, the profile and the signature.
const (
	sampleOptional            = "Assets/optional.txt"
	sampleFramework           = "Frameworks/Kit.framework"
	sampleFrameworkExecutable = "Kit"
	sampleFrameworkResource   = "kit.txt"
)

var sampleSymlinks = map[string]string{"Assets/link.txt": "resource.txt"}

// sampleRules are the resource rules Xcode writes for an iOS app.
var sampleRules = map[string]any{
	"^.*":                true,
	`^.*\.lproj/`:        map[string]any{"optional": true, "weight": 1000.0},
	`^(.*/)?\.DS_Store$`: map[string]any{"omit": true, "weight": 2000.0},
	`^Info\.plist$`:      map[string]any{"omit": true, "weight": 20.0},
	`^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/`: map[string]any{"nested": true, "weight": 10.0},
}

func sampleFiles(spec Spec) ([]sampleEntry, error) {
	files := []sampleEntry{
		{name: "Base.lproj/Main.strings", mode: 0o644, data: []byte(`"title" = "Distribution";` + "\n")},
		{name: "Assets/resource.txt", mode: 0o644, data: []byte("resource\n")},
		{name: sampleOptional, mode: 0o644, data: []byte("optional\n")},
	}
	for _, name := range slices.Sorted(maps.Keys(sampleSymlinks)) {
		files = append(files, sampleEntry{name: name, mode: fs.ModeSymlink | 0o777, data: []byte(sampleSymlinks[name])})
	}
	info, err := encodeBinary(map[string]any{
		"CFBundleExecutable":  sampleFrameworkExecutable,
		"CFBundleIdentifier":  spec.Identifier + ".kit",
		"CFBundlePackageType": "FMWK",
	})
	if err != nil {
		return nil, err
	}
	resource := []byte("kit\n")
	weak, strong := sha1.Sum(resource), sha256.Sum256(resource)
	resources, err := encodeXML(map[string]any{
		"files":  map[string]any{sampleFrameworkResource: weak[:]},
		"files2": map[string]any{sampleFrameworkResource: map[string]any{"hash": weak[:], "hash2": strong[:]}},
		"rules":  sampleRules,
		"rules2": sampleRules,
	})
	if err != nil {
		return nil, err
	}
	executable, err := machOSlice(arm64, Spec{Identifier: spec.Identifier + ".kit", AdHoc: true}, sealed{info: info, resources: resources})
	if err != nil {
		return nil, err
	}
	files = append(files,
		sampleEntry{name: sampleFramework + "/Info.plist", mode: 0o644, data: info},
		sampleEntry{name: sampleFramework + "/" + sampleFrameworkExecutable, mode: 0o755, data: executable},
		sampleEntry{name: sampleFramework + "/" + sampleFrameworkResource, mode: 0o644, data: resource},
		sampleEntry{name: sampleFramework + "/_CodeSignature/CodeResources", mode: 0o644, data: resources},
	)
	for _, name := range slices.Sorted(maps.Keys(spec.Files)) {
		files = append(files, sampleEntry{name: name, mode: 0o644, data: spec.Files[name]})
	}
	return files, nil
}

// sampleResources writes the CodeResources that seals files: each regular file by its SHA-1 and SHA-256, the symlinks
// by their targets and the framework by the cdhash of its executable, with Xcode's rules.
func sampleResources(files []sampleEntry) ([]byte, error) {
	files2 := map[string]any{}
	legacy := map[string]any{}
	for _, file := range files {
		switch {
		case file.mode&fs.ModeSymlink != 0:
			files2[file.name] = map[string]any{"symlink": string(file.data)}
		case strings.HasPrefix(file.name, sampleFramework+"/"):
		default:
			weak, strong := sha1.Sum(file.data), sha256.Sum256(file.data)
			entry := map[string]any{"hash": weak[:], "hash2": strong[:]}
			legacy[file.name] = weak[:]
			if file.name == sampleOptional {
				entry["optional"] = true
				legacy[file.name] = map[string]any{"hash": weak[:], "optional": true}
			}
			files2[file.name] = entry
		}
	}
	executable := files[slices.IndexFunc(files, func(file sampleEntry) bool {
		return file.name == sampleFramework+"/"+sampleFrameworkExecutable
	})].data
	found, err := signatures(bytes.NewReader(executable), int64(len(executable)), defaults.signature, defaults.architectures)
	if err != nil {
		return nil, err
	}
	cdhash, _ := found[0].directories[0].cdhash()
	files2[sampleFramework] = map[string]any{"cdhash": cdhash, "requirement": fmt.Sprintf(`cdhash H"%x"`, cdhash)}
	return encodeXML(map[string]any{"files": legacy, "files2": files2, "rules": sampleRules, "rules2": sampleRules})
}

// sealed is what a code signature binds besides the code: the special slots hash Info.plist, CodeResources and the
// entitlements blob, and CodeResources seals files.
type sealed struct {
	info         []byte
	resources    []byte
	entitlements []byte
	files        []sampleEntry
}

func sampleExecutable(spec Spec, seal sealed) ([]byte, error) {
	images := []architecture{arm64}
	if spec.Universal {
		images = append(images, amd64)
	}
	built := make([]machOImage, 0, len(images))
	for _, target := range images {
		data, err := machOSlice(target, spec, seal)
		if err != nil {
			return nil, err
		}
		built = append(built, machOImage{target: target, data: data})
	}
	if !spec.Universal {
		return built[0].data, nil
	}
	return universal(built), nil
}

// machOSlice writes a 64-bit MH_EXECUTE header and, unless spec.Unsigned, one LC_CODE_SIGNATURE whose superblob
// holds a code directory hashing the header and the sealed files, the requirements, the entitlements and a CMS
// signature over the code directory by SampleCertificate.
func machOSlice(target architecture, spec Spec, seal sealed) ([]byte, error) {
	commands, commandsSize := uint32(0), uint32(0)
	if !spec.Unsigned {
		commands, commandsSize = 1, codeSignatureSize
	}
	codeLimit := align(machHeaderSize+commandsSize, 16)
	image := make([]byte, codeLimit)
	order := binary.LittleEndian
	order.PutUint32(image[0:], 0xFEEDFACF)
	order.PutUint32(image[4:], target.cpu)
	order.PutUint32(image[8:], target.subtype)
	order.PutUint32(image[12:], 2)
	order.PutUint32(image[16:], commands)
	order.PutUint32(image[20:], commandsSize)
	if spec.Unsigned {
		return image, nil
	}
	order.PutUint32(image[32:], codeSignatureCommand)
	order.PutUint32(image[36:], codeSignatureSize)
	order.PutUint32(image[40:], codeLimit)
	measured, err := sampleSuperBlob(spec, image, seal)
	if err != nil {
		return nil, err
	}
	order.PutUint32(image[44:], uint32(len(measured)))
	signature, err := sampleSuperBlob(spec, image, seal)
	if err != nil {
		return nil, err
	}
	return append(image, signature...), nil
}

func sampleSuperBlob(spec Spec, code []byte, seal sealed) ([]byte, error) {
	entitlements := blob(entitlementsMagic, seal.entitlements)
	requirements := binary.BigEndian.AppendUint32(blob(requirementsMagic, nil), 0)
	binary.BigEndian.PutUint32(requirements[4:], uint32(len(requirements)))
	special := [][]byte{seal.info, requirements, seal.resources, nil, entitlements}
	directory := sampleCodeDirectory(spec, code, special)
	cms, err := sampleCMS(spec, directory)
	if err != nil {
		return nil, err
	}
	blobs := []struct {
		slot uint32
		data []byte
	}{
		{slot: 0, data: directory},
		{slot: 2, data: requirements},
		{slot: 5, data: entitlements},
		{slot: signatureWrapperSlot, data: blob(signatureWrapperMagic, cms)},
	}
	header := uint32(12 + 8*len(blobs))
	total := header
	for _, current := range blobs {
		total += uint32(len(current.data))
	}
	data := make([]byte, header, total)
	binary.BigEndian.PutUint32(data[0:], superBlobMagic)
	binary.BigEndian.PutUint32(data[4:], total)
	binary.BigEndian.PutUint32(data[8:], uint32(len(blobs)))
	offset := header
	for index, current := range blobs {
		binary.BigEndian.PutUint32(data[12+index*8:], current.slot)
		binary.BigEndian.PutUint32(data[16+index*8:], offset)
		data = append(data, current.data...)
		offset += uint32(len(current.data))
	}
	return data, nil
}

// sampleCodeDirectory hashes code into one page slot and each special entry into slot -(index+1), a nil entry
// leaving its slot zero.
func sampleCodeDirectory(spec Spec, code []byte, special [][]byte) []byte {
	identifier := append([]byte(spec.Identifier), 0)
	var team []byte
	if !spec.AdHoc && spec.TeamID != "" {
		team = append([]byte(spec.TeamID), 0)
	}
	identifierOffset := uint32(codeDirectorySize)
	teamOffset := uint32(0)
	if team != nil {
		teamOffset = identifierOffset + uint32(len(identifier))
	}
	hashOffset := identifierOffset + uint32(len(identifier)+len(team)+len(special)*sha256.Size)
	hash := sha256.Sum256(code)
	data := make([]byte, hashOffset, hashOffset+uint32(len(hash)))
	order := binary.BigEndian
	order.PutUint32(data[0:], codeDirectoryMagic)
	order.PutUint32(data[4:], hashOffset+uint32(len(hash)))
	order.PutUint32(data[8:], codeDirectoryVersion)
	if spec.AdHoc {
		order.PutUint32(data[12:], adHocFlag)
	}
	order.PutUint32(data[16:], hashOffset)
	order.PutUint32(data[20:], identifierOffset)
	order.PutUint32(data[24:], uint32(len(special)))
	order.PutUint32(data[28:], 1)
	order.PutUint32(data[32:], uint32(len(code)))
	data[36] = sha256.Size
	data[37] = 2
	data[39] = 12
	order.PutUint32(data[teamOffsetPosition:], teamOffset)
	order.PutUint64(data[80:], 1)
	copy(data[identifierOffset:], identifier)
	copy(data[teamOffset:], team)
	for index, content := range special {
		if content != nil {
			digest := sha256.Sum256(content)
			copy(data[hashOffset-uint32(index+1)*sha256.Size:], digest[:])
		}
	}
	return append(data, hash[:]...)
}

func sampleCMS(spec Spec, directory []byte) ([]byte, error) {
	switch {
	case spec.AdHoc || spec.EmptyCMS:
		return nil, nil
	case spec.ForgeCMS:
		return []byte("sample: not a CMS signature"), nil
	}
	certificate, err := SampleCertificate()
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(certificate)
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum512(directory)
	attributes, err := sampleAttributes(digest[:])
	if err != nil {
		return nil, err
	}
	identifier, err := asn1.Marshal(issuerAndSerial{Issuer: asn1.RawValue{FullBytes: parsed.RawIssuer}, Serial: parsed.SerialNumber})
	if err != nil {
		return nil, err
	}
	sha512Algorithm := pkix.AlgorithmIdentifier{Algorithm: oidSHA512}
	return marshalSignedData(signedData{
		Version:          1,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{sha512Algorithm},
		Encapsulated:     encapsulatedContent{ContentType: oidData},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: certificate},
		Signers: []signerInfo{{
			Version:            1,
			Identifier:         asn1.RawValue{FullBytes: identifier},
			DigestAlgorithm:    sha512Algorithm,
			SignedAttributes:   asn1.RawValue{FullBytes: append([]byte{0xA0}, attributes[1:]...)},
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: oidEd25519},
			Signature:          ed25519.Sign(ed25519.NewKeyFromSeed(sampleSeed[:]), attributes),
		}},
	})
}

// sampleAttributes returns the DER SET of signed attributes a CMS signature over content with this digest covers.
func sampleAttributes(digest []byte) ([]byte, error) {
	var attributes []attribute
	for _, value := range []struct {
		kind  asn1.ObjectIdentifier
		value any
	}{{oidContentType, oidData}, {oidMessageDigest, digest}} {
		encoded, err := asn1.Marshal(value.value)
		if err != nil {
			return nil, err
		}
		attributes = append(attributes, attribute{
			Type:   value.kind,
			Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: encoded},
		})
	}
	return asn1.MarshalWithParams(attributes, "set")
}

// marshalSignedData wraps signed data in a CMS ContentInfo.
func marshalSignedData(signed signedData) ([]byte, error) {
	content, err := asn1.Marshal(signed)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(contentInfo{ContentType: oidSignedData, Content: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: content}})
}

func blob(magic uint32, payload []byte) []byte {
	data := make([]byte, 8, 8+len(payload))
	binary.BigEndian.PutUint32(data[0:], magic)
	binary.BigEndian.PutUint32(data[4:], uint32(8+len(payload)))
	return append(data, payload...)
}

func universal(images []machOImage) []byte {
	data := make([]byte, 8+20*len(images))
	binary.BigEndian.PutUint32(data[0:], 0xCAFEBABE)
	binary.BigEndian.PutUint32(data[4:], uint32(len(images)))
	for index, image := range images {
		offset := align(uint32(len(data)), 1<<universalAlignment)
		entry := data[8+20*index:]
		binary.BigEndian.PutUint32(entry[0:], image.target.cpu)
		binary.BigEndian.PutUint32(entry[4:], image.target.subtype)
		binary.BigEndian.PutUint32(entry[8:], offset)
		binary.BigEndian.PutUint32(entry[12:], uint32(len(image.data)))
		binary.BigEndian.PutUint32(entry[16:], universalAlignment)
		data = append(data, make([]byte, offset-uint32(len(data)))...)
		data = append(data, image.data...)
	}
	return data
}

func align(value uint32, boundary uint32) uint32 {
	return (value + boundary - 1) / boundary * boundary
}
