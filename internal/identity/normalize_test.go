package identity

import (
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestNormalizeEmail(t *testing.T) {
	got, err := NormalizeEmail(" \u200bUser.Name+Tag@Example.COM\ufeff ")
	if err != nil {
		t.Fatalf("NormalizeEmail: %v", err)
	}
	if got != "user.name+tag@example.com" {
		t.Fatalf("unexpected email: %q", got)
	}

	invalid := []string{"", "not-an-email", "a@b", "bad <a@b.com>", strings.Repeat("a", 250) + "@b.com"}
	for _, in := range invalid {
		if _, err := NormalizeEmail(in); err == nil {
			t.Errorf("expected error for invalid email %q", in)
		}
	}
}

func TestNormalizeCPFPreservesLeadingZeroAndValidatesDigits(t *testing.T) {
	// Valid CPF with leading zero: 012.345.678-90 -> check digits for 012345678 are 90? Let's compute or use known valid:
	// 52998224725 is a classic valid CPF; let's also check leading zero 00000000191!
	// For 000000001: sum1 = 1*2 = 2 -> (2*10)%11 = 9; sum2 = 1*3 + 9*2 = 21 -> (21*10)%11 = 210%11 = 1 -> 00000000191!
	got, err := NormalizeCPF("000.000.001-91")
	if err != nil {
		t.Fatalf("expected leading-zero CPF valid, got %v", err)
	}
	if got != "00000000191" {
		t.Fatalf("expected leading zeros preserved, got %q", got)
	}

	invalid := []string{"000.000.000-00", "111.111.111-11", "00000000192", "12345", "abc.def.ghi-jk"}
	for _, in := range invalid {
		if _, err := NormalizeCPF(in); err == nil {
			t.Errorf("expected error for invalid CPF %q", in)
		}
	}
}

func TestNormalizePhoneAndStringIdentifier(t *testing.T) {
	p, err := NormalizePhone("+55 (65) 99999-1234")
	if err != nil || p != "+5565999991234" {
		t.Fatalf("unexpected phone normalization: %q err=%v", p, err)
	}
	if _, err := NormalizePhone("65999991234"); err == nil {
		t.Fatal("expected E.164 error without leading +")
	}

	id, err := NormalizeStringIdentifier("  004567  ", true)
	if err != nil || id != "004567" {
		t.Fatalf("expected leading zeros preserved, got %q err=%v", id, err)
	}
}

func TestDeriveSensitiveIndexValueIsolation(t *testing.T) {
	masterKey := []byte("0123456789abcdef0123456789abcdef")
	realmA := uuid.New()
	realmB := uuid.New()
	attrID := uuid.New()

	valA, err := DeriveSensitiveIndexValue(masterKey, realmA, attrID, "00000000191")
	if err != nil {
		t.Fatalf("DeriveSensitiveIndexValue: %v", err)
	}
	valB, err := DeriveSensitiveIndexValue(masterKey, realmB, attrID, "00000000191")
	if err != nil {
		t.Fatalf("DeriveSensitiveIndexValue: %v", err)
	}
	if !strings.HasPrefix(valA, "hmac:") || valA == valB || strings.Contains(valA, "00000000191") {
		t.Fatalf("unexpected HMAC isolation values: valA=%q valB=%q", valA, valB)
	}
}

func FuzzNormalizeCPF(f *testing.F) {
	f.Add("000.000.001-91")
	f.Add("11111111111")
	f.Add("invalid")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = NormalizeCPF(raw)
	})
}

func FuzzNormalizeEmail(f *testing.F) {
	f.Add("user@example.com")
	f.Add("invalid")
	f.Fuzz(func(_ *testing.T, raw string) {
		_, _ = NormalizeEmail(raw)
	})
}
