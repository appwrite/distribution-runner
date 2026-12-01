package verify

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
)

const (
	codeSignatureCommand  = 0x1D
	superBlobMagic        = 0xFADE0CC0
	codeDirectoryMagic    = 0xFADE0C02
	entitlementsMagic     = 0xFADE7171
	derEntitlementsMagic  = 0xFADE7172
	requirementsMagic     = 0xFADE0C01
	signatureWrapperMagic = 0xFADE0B01
	signatureWrapperSlot  = 0x10000
	fatMagic              = 0xCAFEBABE
	adHocFlag             = 0x2
	scatterVersion        = 0x20100
	teamVersion           = 0x20200
	codeLimitVersion      = 0x20300
	codeDirectoryHeader   = 44
	scatterOffsetPosition = 44
	teamOffsetPosition    = 48
	codeLimitPosition     = 56
)

// Special slots a code directory seals besides the code pages.
const (
	infoSlot            = 1
	requirementsSlot    = 2
	resourcesSlot       = 3
	entitlementsSlot    = 5
	derEntitlementsSlot = 7
)

// signature is what one Mach-O slice's embedded code signature declares. directory is the code directory in slot 0,
// the one the CMS signature covers; special holds the blobs of special slots by slot; cms is the payload of the CMS
// wrapper, which every signature but an ad hoc one carries; unsealed says why the slice's code pages do not match
// directory and is empty when they do.
type signature struct {
	present      bool
	adHoc        bool
	team         string
	entitlements []byte
	directory    *codeDirectory
	special      map[uint32][]byte
	cms          []byte
	unsealed     string
	cdhashes     [][]byte
}

// codeDirectory is a parsed code directory blob. A zero pageSize makes the whole code limit one page.
type codeDirectory struct {
	raw          []byte
	adHoc        bool
	team         string
	identifier   string
	scatter      bool
	hashType     byte
	hashSize     uint64
	hashOffset   uint64
	specialSlots uint64
	codeSlots    uint64
	codeLimit    uint64
	pageSize     uint64
}

// signatures reads the code signature of every slice of a thin or universal Mach-O executable, refusing a universal
// binary of more than architectures slices before debug/macho parses each one.
func signatures(reader io.ReaderAt, size int64, limit int64, architectures uint32) ([]signature, error) {
	header := make([]byte, 8)
	if _, err := reader.ReadAt(header, 0); err == nil && binary.BigEndian.Uint32(header) == fatMagic {
		if count := binary.BigEndian.Uint32(header[4:]); count > architectures {
			return nil, fmt.Errorf("universal binary declares %d slices, limit %d", count, architectures)
		}
	}
	fat, err := macho.NewFatFile(reader)
	if errors.Is(err, macho.ErrNotFat) {
		file, err := macho.NewFile(io.NewSectionReader(reader, 0, size))
		if err != nil {
			return nil, err
		}
		found, err := sliceSignature(file, reader, size, limit)
		if err != nil {
			return nil, err
		}
		return []signature{found}, nil
	}
	if err != nil {
		return nil, err
	}
	if len(fat.Arches) == 0 {
		return nil, errors.New("universal binary has no slices")
	}
	found := make([]signature, 0, len(fat.Arches))
	for _, arch := range fat.Arches {
		if uint64(arch.Offset)+uint64(arch.Size) > uint64(size) {
			return nil, fmt.Errorf("slice %v runs past the end of the file", arch.Cpu)
		}
		slice := io.NewSectionReader(reader, int64(arch.Offset), int64(arch.Size))
		current, err := sliceSignature(arch.File, slice, int64(arch.Size), limit)
		if err != nil {
			return nil, fmt.Errorf("slice %v: %w", arch.Cpu, err)
		}
		found = append(found, current)
	}
	return found, nil
}

func sliceSignature(file *macho.File, slice io.ReaderAt, size int64, limit int64) (signature, error) {
	var command []byte
	for _, load := range file.Loads {
		raw := load.Raw()
		if len(raw) < 8 || file.ByteOrder.Uint32(raw) != codeSignatureCommand {
			continue
		}
		if command != nil {
			return signature{}, errors.New("more than one code signature command")
		}
		command = raw
	}
	if command == nil {
		return signature{}, nil
	}
	if len(command) < 16 {
		return signature{}, errors.New("code signature command is truncated")
	}
	offset := uint64(file.ByteOrder.Uint32(command[8:]))
	length := uint64(file.ByteOrder.Uint32(command[12:]))
	if length > uint64(limit) {
		return signature{}, fmt.Errorf("code signature of %d bytes exceeds %d", length, limit)
	}
	if offset+length > uint64(size) {
		return signature{}, errors.New("code signature runs past the end of the slice")
	}
	blob := make([]byte, length)
	if _, err := slice.ReadAt(blob, int64(offset)); err != nil {
		return signature{}, fmt.Errorf("read code signature: %w", err)
	}
	found, err := superBlob(blob)
	if err != nil {
		return signature{}, err
	}
	if found.directory != nil {
		if found.unsealed, err = codePages(slice, size, *found.directory); err != nil {
			return signature{}, fmt.Errorf("read code pages: %w", err)
		}
	}
	return found, nil
}

// codePages says why the slice's code up to the code limit does not hash, page by page, to the directory's code slots,
// or returns empty when every page matches.
func codePages(slice io.ReaderAt, size int64, directory codeDirectory) (string, error) {
	newHash, ok := hashes(directory)
	if !ok {
		return fmt.Sprintf("code directory hash type %d with size %d is not supported", directory.hashType, directory.hashSize), nil
	}
	if directory.scatter {
		return "code directory scatter vectors are not supported", nil
	}
	if directory.codeLimit > uint64(size) {
		return "code directory code limit runs past the end of the slice", nil
	}
	pageSize := directory.pageSize
	if pageSize == 0 {
		pageSize = max(directory.codeLimit, 1)
	}
	pages := (directory.codeLimit + pageSize - 1) / pageSize
	if pages != directory.codeSlots {
		return fmt.Sprintf("code directory declares %d code pages, its code limit needs %d", directory.codeSlots, pages), nil
	}
	if pages > (uint64(len(directory.raw))-directory.hashOffset)/directory.hashSize {
		return "code directory code hashes overrun the blob", nil
	}
	reader := io.NewSectionReader(slice, 0, int64(directory.codeLimit))
	for page := range pages {
		current := newHash()
		if _, err := io.CopyN(current, reader, int64(min(pageSize, directory.codeLimit-page*pageSize))); err != nil {
			return "", err
		}
		start := directory.hashOffset + page*directory.hashSize
		if !bytes.Equal(current.Sum(nil)[:directory.hashSize], directory.raw[start:start+directory.hashSize]) {
			return fmt.Sprintf("the code signature does not seal page %d of the executable", page), nil
		}
	}
	return "", nil
}

// hashes returns the hash a code directory's type names, when its declared size is the one that type truncates to.
func hashes(directory codeDirectory) (func() hash.Hash, bool) {
	var newHash func() hash.Hash
	var size uint64
	switch directory.hashType {
	case 1:
		newHash, size = sha1.New, sha1.Size
	case 2:
		newHash, size = sha256.New, sha256.Size
	case 3:
		newHash, size = sha256.New, 20
	case 4:
		newHash, size = sha512.New384, sha512.Size384
	default:
		return nil, false
	}
	return newHash, directory.hashSize == size
}

// sealed returns the hash a code directory keeps for a special slot, nil when the slot is beyond its special slots or
// zero.
func (d codeDirectory) sealed(slot uint32) []byte {
	if uint64(slot) > d.specialSlots || d.hashSize == 0 {
		return nil
	}
	value := d.raw[d.hashOffset-uint64(slot)*d.hashSize : d.hashOffset-uint64(slot-1)*d.hashSize]
	if bytes.Count(value, []byte{0}) == len(value) {
		return nil
	}
	return value
}

func (d codeDirectory) digest(data []byte) []byte {
	newHash, _ := hashes(d)
	current := newHash()
	current.Write(data)
	return current.Sum(nil)[:d.hashSize]
}

func superBlob(data []byte) (signature, error) {
	if len(data) < 12 || binary.BigEndian.Uint32(data) != superBlobMagic {
		return signature{}, errors.New("code signature is not a superblob")
	}
	length := uint64(binary.BigEndian.Uint32(data[4:]))
	if length < 12 || length > uint64(len(data)) {
		return signature{}, errors.New("superblob length does not fit the code signature")
	}
	data = data[:length]
	count := uint64(binary.BigEndian.Uint32(data[8:]))
	if count > (length-12)/8 {
		return signature{}, errors.New("superblob index does not fit")
	}
	found := signature{present: true, special: map[uint32][]byte{}}
	directories := 0
	for index := range count {
		offset := uint64(binary.BigEndian.Uint32(data[12+index*8+4:]))
		if offset+8 > length {
			return signature{}, errors.New("superblob entry lies outside the superblob")
		}
		size := uint64(binary.BigEndian.Uint32(data[offset+4:]))
		if size < 8 || size > length-offset {
			return signature{}, errors.New("superblob entry length does not fit")
		}
		slot := binary.BigEndian.Uint32(data[12+index*8:])
		blob := data[offset : offset+size]
		if slot >= infoSlot && slot <= derEntitlementsSlot {
			if _, duplicate := found.special[slot]; duplicate {
				return signature{}, fmt.Errorf("two blobs in special slot %d", slot)
			}
			found.special[slot] = blob
		}
		switch binary.BigEndian.Uint32(blob) {
		case codeDirectoryMagic:
			directory, err := parseCodeDirectory(blob)
			if err != nil {
				return signature{}, err
			}
			if directories > 0 && directory.team != found.team {
				return signature{}, errors.New("code directories name different teams")
			}
			if cdhash, ok := directory.cdhash(); ok && (slot == 0 || slot >= alternateFirst && slot <= alternateLast) {
				found.cdhashes = append(found.cdhashes, cdhash)
			}
			if slot == 0 {
				if found.directory != nil {
					return signature{}, errors.New("two code directories in slot 0")
				}
				found.directory = &directory
			}
			found.team = directory.team
			found.adHoc = found.adHoc || directory.adHoc
			directories++
		case entitlementsMagic:
			if found.entitlements != nil {
				return signature{}, errors.New("more than one entitlements blob")
			}
			found.entitlements = blob[8:]
		case signatureWrapperMagic:
			if slot == signatureWrapperSlot {
				found.cms = blob[8:]
			}
		}
	}
	if directories == 0 {
		return signature{}, errors.New("code signature has no code directory")
	}
	return found, nil
}

func parseCodeDirectory(blob []byte) (codeDirectory, error) {
	if len(blob) < codeDirectoryHeader {
		return codeDirectory{}, errors.New("code directory is truncated")
	}
	order := binary.BigEndian
	version := order.Uint32(blob[8:])
	directory := codeDirectory{
		raw:          blob,
		adHoc:        order.Uint32(blob[12:])&adHocFlag != 0,
		hashOffset:   uint64(order.Uint32(blob[16:])),
		specialSlots: uint64(order.Uint32(blob[24:])),
		codeSlots:    uint64(order.Uint32(blob[28:])),
		codeLimit:    uint64(order.Uint32(blob[32:])),
		hashSize:     uint64(blob[36]),
		hashType:     blob[37],
	}
	if shift := blob[39]; shift != 0 {
		if shift > 30 {
			return codeDirectory{}, fmt.Errorf("code directory page size 2^%d is too large", shift)
		}
		directory.pageSize = 1 << shift
	}
	if directory.hashOffset > uint64(len(blob)) || directory.specialSlots*directory.hashSize > directory.hashOffset {
		return codeDirectory{}, errors.New("code directory hashes lie outside the code directory")
	}
	identifier, err := cString(blob, uint64(order.Uint32(blob[20:])), "identifier")
	if err != nil {
		return codeDirectory{}, err
	}
	directory.identifier = identifier
	if version >= scatterVersion {
		if len(blob) < scatterOffsetPosition+4 {
			return codeDirectory{}, errors.New("code directory is too short for its version")
		}
		directory.scatter = order.Uint32(blob[scatterOffsetPosition:]) != 0
	}
	if version >= teamVersion {
		if len(blob) < teamOffsetPosition+4 {
			return codeDirectory{}, errors.New("code directory is too short for its version")
		}
		if offset := uint64(order.Uint32(blob[teamOffsetPosition:])); offset != 0 {
			if directory.team, err = cString(blob, offset, "team identifier"); err != nil {
				return codeDirectory{}, err
			}
		}
	}
	if version >= codeLimitVersion && len(blob) >= codeLimitPosition+8 {
		if limit := order.Uint64(blob[codeLimitPosition:]); limit != 0 {
			directory.codeLimit = limit
		}
	}
	return directory, nil
}

func cString(blob []byte, offset uint64, name string) (string, error) {
	if offset >= uint64(len(blob)) {
		return "", fmt.Errorf("%s lies outside the code directory", name)
	}
	end := bytes.IndexByte(blob[offset:], 0)
	if end < 0 {
		return "", fmt.Errorf("%s is not terminated", name)
	}
	return string(blob[offset : offset+uint64(end)]), nil
}
