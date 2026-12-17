package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"regexp"
	"strings"
	"unicode"
	"uuid"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/text/unicode/norm"
)

var (
	ErrInvalidEmail      = errors.New("invalid email address")
	ErrInvalidCPF        = errors.New("invalid CPF")
	ErrInvalidCNPJ       = errors.New("invalid CNPJ")
	ErrInvalidPhone      = errors.New("invalid E.164 phone number")
	ErrInvalidIdentifier = errors.New("invalid identifier")

	cnpjRegexp = regexp.MustCompile(`^[0-9A-Z]{12}[0-9]{2}$`)
	e164Regexp = regexp.MustCompile(`^\+[1-9]\d{6,14}$`)
)

// CleanUnicode normalizes to NFKC, strips invisible format/control characters, and trims whitespace.
func CleanUnicode(raw string) string {
	nfkc := norm.NFKC.String(raw)
	var b strings.Builder
	b.Grow(len(nfkc))
	for _, r := range nfkc {
		if unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cc, r) {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// NormalizeEmail normalizes and validates an email address.
func NormalizeEmail(raw string) (string, error) {
	cleaned := strings.ToLower(CleanUnicode(raw))
	if cleaned == "" || len(cleaned) > 254 || strings.ContainsAny(cleaned, " \t\r\n<>") {
		return "", ErrInvalidEmail
	}
	addr, err := mail.ParseAddress(cleaned)
	if err != nil || addr.Address != cleaned {
		return "", ErrInvalidEmail
	}
	at := strings.LastIndexByte(cleaned, '@')
	if at <= 0 || !strings.Contains(cleaned[at+1:], ".") {
		return "", ErrInvalidEmail
	}
	return cleaned, nil
}

// NormalizeCPF strips standard punctuation ('.', '-', whitespace), validates length (11 digits)
// and modulo-11 check digits, and returns the canonical 11-digit string preserving leading zeros.
func NormalizeCPF(raw string) (string, error) {
	cleaned := CleanUnicode(raw)
	var digits strings.Builder
	digits.Grow(11)
	for _, r := range cleaned {
		switch {
		case r >= '0' && r <= '9':
			digits.WriteRune(r)
		case r == '.' || r == '-' || r == ' ':
			continue
		default:
			return "", ErrInvalidCPF
		}
	}
	cpf := digits.String()
	if len(cpf) != 11 {
		return "", ErrInvalidCPF
	}
	allSame := true
	for i := 1; i < 11; i++ {
		if cpf[i] != cpf[0] {
			allSame = false
			break
		}
	}
	if allSame {
		return "", ErrInvalidCPF
	}
	if !verifyCPFCheckDigits(cpf) {
		return "", ErrInvalidCPF
	}
	return cpf, nil
}

func verifyCPFCheckDigits(cpf string) bool {
	sum1 := 0
	for i := range 9 {
		sum1 += int(cpf[i]-'0') * (10 - i)
	}
	rem1 := (sum1 * 10) % 11
	if rem1 == 10 {
		rem1 = 0
	}
	if rem1 != int(cpf[9]-'0') {
		return false
	}

	sum2 := 0
	for i := range 10 {
		sum2 += int(cpf[i]-'0') * (11 - i)
	}
	rem2 := (sum2 * 10) % 11
	if rem2 == 10 {
		rem2 = 0
	}
	return rem2 == int(cpf[10]-'0')
}

// NormalizeCNPJ strips standard punctuation ('.', '/', '-', whitespace) and validates both the numeric
// and the alphanumeric CNPJ (issued since July 2026): 12 letters or digits plus 2 check digits. It
// returns the canonical 14-character upper-case value.
func NormalizeCNPJ(raw string) (string, error) {
	cnpj := strings.ToUpper(strings.NewReplacer(".", "", "/", "", "-", "", " ", "").Replace(CleanUnicode(raw)))
	if !cnpjRegexp.MatchString(cnpj) || strings.Count(cnpj, cnpj[:1]) == len(cnpj) {
		return "", ErrInvalidCNPJ
	}
	if cnpjCheckDigit(cnpj[:12]) != cnpj[12] || cnpjCheckDigit(cnpj[:13]) != cnpj[13] {
		return "", ErrInvalidCNPJ
	}
	return cnpj, nil
}

// cnpjCheckDigit computes a modulo-11 check digit. Weights run from 2 to 9 starting at the rightmost
// character, and each character is worth its ASCII code minus 48, as defined by Receita Federal.
func cnpjCheckDigit(base string) byte {
	sum := 0
	for i := range len(base) {
		sum += int(base[len(base)-1-i]-'0') * (2 + i%8)
	}
	if rem := sum % 11; rem >= 2 {
		return byte('0' + 11 - rem)
	}
	return '0'
}

// NormalizePhone strips visual separators and validates E.164 format (+<country><number>).
func NormalizePhone(raw string) (string, error) {
	cleaned := CleanUnicode(raw)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch r {
		case ' ', '-', '(', ')':
			continue
		default:
			b.WriteRune(r)
		}
	}
	phone := b.String()
	if !e164Regexp.MatchString(phone) {
		return "", ErrInvalidPhone
	}
	return phone, nil
}

// NormalizeStringIdentifier applies NFKC + trim and optional case folding while preserving leading zeros.
func NormalizeStringIdentifier(raw string, caseSensitive bool) (string, error) {
	cleaned := CleanUnicode(raw)
	if cleaned == "" {
		return "", ErrInvalidIdentifier
	}
	if !caseSensitive {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned, nil
}

// DeriveSensitiveIndexValue computes a realm- and attribute-scoped HMAC-SHA256 index value
// for sensitive unique identifiers (such as CPF) to mitigate offline enumeration on DB leaks.
func DeriveSensitiveIndexValue(masterKey []byte, realmID, attrID uuid.UUID, normalized string) (string, error) {
	if len(masterKey) < 32 {
		return "", errors.New("master key must be at least 32 bytes")
	}
	if realmID == uuid.Nil() || attrID == uuid.Nil() {
		return "", errors.New("realmID and attrID are required")
	}
	info := fmt.Sprintf("identra:sensitive-index:v1:%s:%s", realmID.String(), attrID.String())
	reader := hkdf.New(sha256.New, masterKey, nil, []byte(info))
	hmacKey := make([]byte, 32)
	if _, err := io.ReadFull(reader, hmacKey); err != nil {
		return "", fmt.Errorf("derive hmac key: %w", err)
	}
	defer func() {
		for i := range hmacKey {
			hmacKey[i] = 0
		}
	}()

	mac := hmac.New(sha256.New, hmacKey)
	mac.Write([]byte(normalized))
	return "hmac:" + hex.EncodeToString(mac.Sum(nil)), nil
}
