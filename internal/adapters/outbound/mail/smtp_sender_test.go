package mail

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
)

func TestSMTPSenderAntiSSRFAndTLSValidation(t *testing.T) {
	if _, err := NewSMTPSender(SMTPConfig{Host: "169.254.169.254", Port: "25", From: "no-reply@example.com"}); err == nil {
		t.Fatal("expected anti-SSRF error for link-local SMTP host")
	}
	if _, err := NewSMTPSender(SMTPConfig{Host: "smtp.example.test", Port: "587", From: "no-reply@example.test", TLSMode: "ssl3"}); err == nil {
		t.Fatal("expected invalid TLS mode to be rejected")
	}
}

func TestSMTPSenderPlaintextRelayUsesBareEnvelopeAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	commands := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		var got []string
		fmt.Fprint(conn, "220 test ESMTP\r\n")
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				commands <- got
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if inData {
				if line == "." {
					inData = false
					fmt.Fprint(conn, "250 queued\r\n")
				}
				continue
			}
			got = append(got, line)
			switch {
			case strings.HasPrefix(line, "EHLO"):
				fmt.Fprint(conn, "250 test\r\n")
			case line == "DATA":
				inData = true
				fmt.Fprint(conn, "354 go\r\n")
			case line == "QUIT":
				fmt.Fprint(conn, "221 bye\r\n")
				commands <- got
				return
			default:
				fmt.Fprint(conn, "250 ok\r\n")
			}
		}
	}()

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	if _, err := NewSMTPSender(SMTPConfig{Host: "127.0.0.1", Port: port, From: "Identra <no-reply@example.test>", TLSMode: SMTPTLSNone}); err == nil {
		t.Fatal("a loopback relay must be refused unless private hosts are allowed")
	}
	sender, err := NewSMTPSender(SMTPConfig{Host: "127.0.0.1", Port: port, From: "Identra <no-reply@example.test>", TLSMode: SMTPTLSNone, AllowPrivateHost: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := sender.SendSMTP(context.Background(), "user@example.test", "Assunto", "corpo"); err != nil {
		t.Fatalf("SendSMTP: %v", err)
	}
	got := strings.Join(<-commands, "\n")
	if !strings.Contains(got, "MAIL FROM:<no-reply@example.test>") || !strings.Contains(got, "RCPT TO:<user@example.test>") {
		t.Fatalf("unexpected SMTP envelope:\n%s", got)
	}
	if strings.Contains(got, "AUTH") {
		t.Fatalf("no AUTH expected without credentials:\n%s", got)
	}
}
