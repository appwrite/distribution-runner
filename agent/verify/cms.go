package verify

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
)

var (
	oidData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidSignedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

	oidSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidRSA             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidECDSA           = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidEd25519         = asn1.ObjectIdentifier{1, 3, 101, 112}
)

// berDepth bounds how deeply nested a BER encoding may be before it is refused.
const berDepth = 32

type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type signedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	Encapsulated     encapsulatedContent
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	Revocations      asn1.RawValue `asn1:"optional,tag:1"`
	Signers          []signerInfo  `asn1:"set"`
}

type encapsulatedContent struct {
	ContentType asn1.ObjectIdentifier
	Content     []byte `asn1:"explicit,optional,tag:0"`
}

type signerInfo struct {
	Version            int
	Identifier         asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttributes   asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttributes asn1.RawValue `asn1:"optional,tag:1"`
}

type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}

type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

// parseSignedData decodes a BER or DER CMS ContentInfo holding SignedData, as Apple writes code signatures and
// provisioning profiles.
func parseSignedData(data []byte) (signedData, error) {
	normalised, err := der(data)
	if err != nil {
		return signedData{}, err
	}
	var info contentInfo
	if rest, err := asn1.Unmarshal(normalised, &info); err != nil {
		return signedData{}, fmt.Errorf("cms content info: %w", err)
	} else if len(rest) > 0 {
		return signedData{}, errors.New("cms content info has trailing data")
	}
	if !info.ContentType.Equal(oidSignedData) {
		return signedData{}, fmt.Errorf("cms content type %v is not signed data", info.ContentType)
	}
	var signed signedData
	if rest, err := asn1.Unmarshal(info.Content.Bytes, &signed); err != nil {
		return signedData{}, fmt.Errorf("cms signed data: %w", err)
	} else if len(rest) > 0 {
		return signedData{}, errors.New("cms signed data has trailing data")
	}
	return signed, nil
}

// cmsSigner verifies that data is a CMS signature by exactly one signer over the detached content and returns the
// signer's certificate. It checks the signature only, not the certificate's chain.
func cmsSigner(data []byte, content []byte) (*x509.Certificate, error) {
	signed, err := parseSignedData(data)
	if err != nil {
		return nil, err
	}
	if len(signed.Signers) != 1 {
		return nil, fmt.Errorf("cms has %d signers, want exactly one", len(signed.Signers))
	}
	if len(signed.Encapsulated.Content) > 0 {
		return nil, errors.New("cms carries content instead of signing the code directory")
	}
	signer := signed.Signers[0]
	var certificates []*x509.Certificate
	if len(signed.Certificates.Bytes) > 0 {
		if certificates, err = x509.ParseCertificates(signed.Certificates.Bytes); err != nil {
			return nil, fmt.Errorf("cms certificates: %w", err)
		}
	}
	certificate, err := signerCertificate(signer.Identifier, certificates)
	if err != nil {
		return nil, err
	}
	hash, err := digestHash(signer.DigestAlgorithm.Algorithm)
	if err != nil {
		return nil, err
	}
	message := content
	if len(signer.SignedAttributes.FullBytes) > 0 {
		if message, err = signedAttributes(signer.SignedAttributes.FullBytes, hash, content); err != nil {
			return nil, err
		}
	}
	algorithm, err := signatureAlgorithm(signer.SignatureAlgorithm.Algorithm, hash)
	if err != nil {
		return nil, err
	}
	if err := certificate.CheckSignature(algorithm, message, signer.Signature); err != nil {
		return nil, fmt.Errorf("cms signature does not verify over the code directory: %w", err)
	}
	return certificate, nil
}

func signerCertificate(identifier asn1.RawValue, certificates []*x509.Certificate) (*x509.Certificate, error) {
	switch {
	case identifier.Class == asn1.ClassUniversal && identifier.Tag == asn1.TagSequence:
		var reference issuerAndSerial
		if _, err := asn1.Unmarshal(identifier.FullBytes, &reference); err != nil {
			return nil, fmt.Errorf("cms signer identifier: %w", err)
		}
		for _, certificate := range certificates {
			if certificate.SerialNumber.Cmp(reference.Serial) == 0 && bytes.Equal(certificate.RawIssuer, reference.Issuer.FullBytes) {
				return certificate, nil
			}
		}
	case identifier.Class == asn1.ClassContextSpecific && identifier.Tag == 0:
		for _, certificate := range certificates {
			if len(certificate.SubjectKeyId) > 0 && bytes.Equal(certificate.SubjectKeyId, identifier.Bytes) {
				return certificate, nil
			}
		}
	default:
		return nil, errors.New("cms signer identifier is neither an issuer and serial nor a key identifier")
	}
	return nil, errors.New("cms does not carry its signer's certificate")
}

// signedAttributes checks the content type and message digest attributes and returns the DER the signature covers,
// the attributes re-tagged as a SET.
func signedAttributes(raw []byte, hash crypto.Hash, content []byte) ([]byte, error) {
	message := append([]byte{0x31}, raw[1:]...)
	var attributes []attribute
	if rest, err := asn1.UnmarshalWithParams(message, &attributes, "set"); err != nil {
		return nil, fmt.Errorf("cms signed attributes: %w", err)
	} else if len(rest) > 0 {
		return nil, errors.New("cms signed attributes have trailing data")
	}
	var contentType, digest bool
	for _, current := range attributes {
		switch {
		case current.Type.Equal(oidContentType):
			var value asn1.ObjectIdentifier
			if err := singleValue(current, &value); err != nil || contentType || !value.Equal(oidData) {
				return nil, errors.New("cms content type attribute is not a single id-data")
			}
			contentType = true
		case current.Type.Equal(oidMessageDigest):
			var value []byte
			if err := singleValue(current, &value); err != nil || digest {
				return nil, errors.New("cms message digest attribute is not a single octet string")
			}
			sum := hash.New()
			sum.Write(content)
			if !bytes.Equal(value, sum.Sum(nil)) {
				return nil, errors.New("cms message digest does not match the code directory")
			}
			digest = true
		}
	}
	if !contentType || !digest {
		return nil, errors.New("cms signed attributes lack the content type or message digest")
	}
	return message, nil
}

func singleValue(current attribute, value any) error {
	rest, err := asn1.Unmarshal(current.Values.Bytes, value)
	if err != nil {
		return err
	}
	if len(rest) > 0 {
		return errors.New("attribute has more than one value")
	}
	return nil
}

func digestHash(algorithm asn1.ObjectIdentifier) (crypto.Hash, error) {
	switch {
	case algorithm.Equal(oidSHA1):
		return crypto.SHA1, nil
	case algorithm.Equal(oidSHA256):
		return crypto.SHA256, nil
	case algorithm.Equal(oidSHA384):
		return crypto.SHA384, nil
	case algorithm.Equal(oidSHA512):
		return crypto.SHA512, nil
	}
	return 0, fmt.Errorf("cms digest algorithm %v is not supported", algorithm)
}

func signatureAlgorithm(algorithm asn1.ObjectIdentifier, hash crypto.Hash) (x509.SignatureAlgorithm, error) {
	rsa := map[crypto.Hash]x509.SignatureAlgorithm{
		crypto.SHA1: x509.SHA1WithRSA, crypto.SHA256: x509.SHA256WithRSA, crypto.SHA384: x509.SHA384WithRSA, crypto.SHA512: x509.SHA512WithRSA,
	}
	ecdsa := map[crypto.Hash]x509.SignatureAlgorithm{
		crypto.SHA1: x509.ECDSAWithSHA1, crypto.SHA256: x509.ECDSAWithSHA256, crypto.SHA384: x509.ECDSAWithSHA384, crypto.SHA512: x509.ECDSAWithSHA512,
	}
	switch {
	case algorithm.Equal(oidRSA):
		return rsa[hash], nil
	case algorithm.Equal(oidSHA256WithRSA):
		return x509.SHA256WithRSA, nil
	case algorithm.Equal(oidSHA384WithRSA):
		return x509.SHA384WithRSA, nil
	case algorithm.Equal(oidSHA512WithRSA):
		return x509.SHA512WithRSA, nil
	case algorithm.Equal(oidECDSA):
		return ecdsa[hash], nil
	case algorithm.Equal(oidECDSAWithSHA256):
		return x509.ECDSAWithSHA256, nil
	case algorithm.Equal(oidECDSAWithSHA384):
		return x509.ECDSAWithSHA384, nil
	case algorithm.Equal(oidECDSAWithSHA512):
		return x509.ECDSAWithSHA512, nil
	case algorithm.Equal(oidEd25519):
		return x509.PureEd25519, nil
	}
	return x509.UnknownSignatureAlgorithm, fmt.Errorf("cms signature algorithm %v is not supported", algorithm)
}

// developerCertificates returns the DeveloperCertificates of a provisioning profile, a CMS SignedData whose content is
// the profile's property list. It reads the content without checking the profile's own signature.
func developerCertificates(profile []byte) ([][]byte, error) {
	signed, err := parseSignedData(profile)
	if err != nil {
		return nil, err
	}
	if !signed.Encapsulated.ContentType.Equal(oidData) || len(signed.Encapsulated.Content) == 0 {
		return nil, errors.New("provisioning profile carries no property list")
	}
	dictionary, err := decodeDictionary(signed.Encapsulated.Content)
	if err != nil {
		return nil, fmt.Errorf("provisioning profile: %w", err)
	}
	entries, ok := dictionary["DeveloperCertificates"].([]any)
	if !ok {
		return nil, errors.New("provisioning profile has no DeveloperCertificates")
	}
	certificates := make([][]byte, 0, len(entries))
	for _, entry := range entries {
		certificate, ok := entry.([]byte)
		if !ok {
			return nil, errors.New("provisioning profile DeveloperCertificates holds something other than data")
		}
		certificates = append(certificates, certificate)
	}
	return certificates, nil
}

// der rewrites a BER encoding with the DER lengths encoding/asn1 needs: indefinite and non-minimal lengths become
// minimal definite ones and constructed octet strings become primitive ones. Tags and contents are kept, so DER input
// comes back byte for byte.
func der(data []byte) ([]byte, error) {
	encoded, rest, err := derElement(data, 0)
	if err != nil {
		return nil, err
	}
	if len(rest) > 0 {
		return nil, errors.New("ber has trailing data")
	}
	return encoded, nil
}

func derElement(data []byte, depth int) ([]byte, []byte, error) {
	if depth > berDepth {
		return nil, nil, errors.New("ber nests too deeply")
	}
	if len(data) < 2 {
		return nil, nil, errors.New("ber element is truncated")
	}
	identifier := 1
	if data[0]&0x1F == 0x1F {
		for identifier < len(data) && data[identifier]&0x80 != 0 {
			identifier++
		}
		identifier++
		if identifier >= len(data) {
			return nil, nil, errors.New("ber tag is truncated")
		}
	}
	tag, constructed := data[:identifier], data[0]&0x20 != 0
	length, header, indefinite, err := berLength(data[identifier:])
	if err != nil {
		return nil, nil, err
	}
	body := data[identifier+header:]
	if !indefinite && uint64(len(body)) < length {
		return nil, nil, errors.New("ber element overruns its parent")
	}
	if !constructed {
		if indefinite {
			return nil, nil, errors.New("ber primitive element has an indefinite length")
		}
		return element(tag, body[:length]), body[length:], nil
	}
	var children []byte
	var octets []byte
	octetString := len(tag) == 1 && tag[0] == 0x24
	rest := body
	if !indefinite {
		rest = body[:length]
	}
	for {
		if indefinite && len(rest) >= 2 && rest[0] == 0 && rest[1] == 0 {
			rest = rest[2:]
			break
		}
		if !indefinite && len(rest) == 0 {
			break
		}
		child, remaining, err := derElement(rest, depth+1)
		if err != nil {
			return nil, nil, err
		}
		if octetString {
			if child[0] != 0x04 {
				return nil, nil, errors.New("ber constructed octet string holds something other than octet strings")
			}
			_, childHeader, _, _ := berLength(child[1:])
			octets = append(octets, child[1+childHeader:]...)
		} else {
			children = append(children, child...)
		}
		rest = remaining
	}
	if !indefinite {
		rest = body[length:]
	}
	if octetString {
		return element([]byte{0x04}, octets), rest, nil
	}
	return element(tag, children), rest, nil
}

func element(tag []byte, content []byte) []byte {
	encoded := append(append([]byte{}, tag...), derLength(len(content))...)
	return append(encoded, content...)
}

func berLength(data []byte) (uint64, int, bool, error) {
	if len(data) == 0 {
		return 0, 0, false, errors.New("ber length is truncated")
	}
	first := data[0]
	if first < 0x80 {
		return uint64(first), 1, false, nil
	}
	if first == 0x80 {
		return 0, 1, true, nil
	}
	count := int(first & 0x7F)
	if count > 8 || len(data) < 1+count {
		return 0, 0, false, errors.New("ber length is truncated or too long")
	}
	var length uint64
	for _, value := range data[1 : 1+count] {
		length = length<<8 | uint64(value)
	}
	if length > uint64(len(data)) {
		return 0, 0, false, errors.New("ber length overruns the data")
	}
	return length, 1 + count, false, nil
}

func derLength(length int) []byte {
	if length < 0x80 {
		return []byte{byte(length)}
	}
	var encoded []byte
	for value := length; value > 0; value >>= 8 {
		encoded = append([]byte{byte(value)}, encoded...)
	}
	return append([]byte{0x80 | byte(len(encoded))}, encoded...)
}
