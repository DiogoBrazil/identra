// Package notify defines pure domain models, backoff policy, and e-mail template rendering
// for the transactional notification outbox.
package notify

import (
	"strings"
	"time"
	"uuid"
)

const (
	OutboxPurpose = "notification_outbox"
	MaxAttempts   = 5
)

// OutboxItem represents a persisted encrypted notification queued for delivery.
type OutboxItem struct {
	ClaimToken    uuid.UUID
	ID            uuid.UUID
	RealmID       *uuid.UUID
	Channel       string
	RecipientEnc  []byte
	Template      string
	PayloadEnc    []byte
	Status        string
	Attempts      int
	NextAttemptAt time.Time
	LastError     string
}

// BackoffDuration computes exponential retry backoff capped at 32 minutes.
func BackoffDuration(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	shift := min(attempts-1, 6)
	return 30 * time.Second * time.Duration(1<<shift)
}

// OutboxAAD constructs the authenticated associated data binding ciphertext to realm and item ID.
func OutboxAAD(realmID *uuid.UUID, id uuid.UUID) []byte {
	r := "global"
	if realmID != nil {
		r = realmID.String()
	}
	return []byte("outbox:" + r + ":" + id.String())
}

// RenderTemplate builds the localized subject and plain-text body for a notification template.
func RenderTemplate(name string, payload map[string]any) (string, string) {
	switch name {
	case "password_reset":
		link, _ := payload["link"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		if locale == "en" {
			return "Password reset — " + realmName,
				"We received a request to reset the password of your " + realmName + " account.\r\n\r\n" +
					"Open the link below within 15 minutes to choose a new password:\r\n" + link + "\r\n\r\n" +
					"The link works only once. If you did not ask for this, ignore this e-mail: your password stays the same.\r\n"
		}
		return "Redefinição de senha — " + realmName,
			"Recebemos uma solicitação para redefinir a senha da sua conta em " + realmName + ".\r\n\r\n" +
				"Abra o link abaixo em até 15 minutos para escolher uma nova senha:\r\n" + link + "\r\n\r\n" +
				"O link pode ser usado uma única vez. Se você não fez esta solicitação, ignore este e-mail: sua senha continua a mesma.\r\n"
	case "email_verification":
		link, _ := payload["link"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		setPassword, _ := payload["set_password"].(bool)
		if locale == "en" {
			action := "Open the link below within 24 hours to confirm your e-mail address:"
			if setPassword {
				action = "Open the link below within 24 hours to confirm your e-mail address and choose your password:"
			}
			return "Confirm your e-mail — " + realmName,
				"Your " + realmName + " account needs a confirmed e-mail address before you can sign in.\r\n\r\n" +
					action + "\r\n" + link + "\r\n\r\n" +
					"The link works only once. If you did not expect this e-mail, ignore it.\r\n"
		}
		action := "Abra o link abaixo em até 24 horas para confirmar seu e-mail:"
		if setPassword {
			action = "Abra o link abaixo em até 24 horas para confirmar seu e-mail e definir sua senha:"
		}
		return "Confirme seu e-mail — " + realmName,
			"Sua conta em " + realmName + " precisa de um e-mail confirmado antes do primeiro acesso.\r\n\r\n" +
				action + "\r\n" + link + "\r\n\r\n" +
				"O link pode ser usado uma única vez. Se você não esperava este e-mail, ignore-o.\r\n"
	case "email_change_confirm":
		link, _ := payload["link"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		if locale == "en" {
			return "Confirm your new e-mail — " + realmName,
				"A request was made to change the e-mail address of your " + realmName + " account to this address.\r\n\r\n" +
					"Open the link below within 24 hours to confirm the change:\r\n" + link + "\r\n\r\n" +
					"The link works only once. Your previous e-mail remains active until you confirm.\r\n" +
					"If you did not request this change, ignore this message.\r\n"
		}
		return "Confirme seu novo e-mail — " + realmName,
			"Foi solicitada a alteração do endereço de e-mail da sua conta em " + realmName + " para este endereço.\r\n\r\n" +
				"Abra o link abaixo em até 24 horas para confirmar a alteração:\r\n" + link + "\r\n\r\n" +
				"O link pode ser usado uma única vez. Seu e-mail anterior continua ativo até a confirmação.\r\n" +
				"Se você não solicitou esta alteração, ignore esta mensagem.\r\n"
	case "email_change_notice":
		cancelLink, _ := payload["cancel_link"].(string)
		approveLink, _ := payload["approve_link"].(string)
		newEmail, _ := payload["new_email"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		if approveLink != "" {
			if locale == "en" {
				return "Confirm the e-mail change of your account — " + realmName,
					"We received a request to change the e-mail address of your " + realmName + " account to " + newEmail + ".\r\n\r\n" +
						"If you did NOT request this change, cancel it immediately using the link below and change your password:\r\n" + cancelLink + "\r\n\r\n" +
						"If this was you, open the link below within 24 hours to approve it. The change only takes effect after both this address and the new one confirm:\r\n" + approveLink + "\r\n"
			}
			return "Confirme a alteração de e-mail da sua conta — " + realmName,
				"Recebemos uma solicitação para alterar o endereço de e-mail da sua conta em " + realmName + " para " + newEmail + ".\r\n\r\n" +
					"Se você NÃO reconhece esta solicitação, cancele imediatamente pelo link abaixo e altere sua senha:\r\n" + cancelLink + "\r\n\r\n" +
					"Se foi você quem solicitou, abra o link abaixo em até 24 horas para autorizar. A alteração só é efetivada depois que este endereço e o novo confirmarem:\r\n" + approveLink + "\r\n"
		}
		if locale == "en" {
			return "Security alert: e-mail change requested — " + realmName,
				"We received a request to change the e-mail address of your " + realmName + " account to " + newEmail + ".\r\n\r\n" +
					"If this was you, no action is needed here: simply confirm the link sent to the new address.\r\n\r\n" +
					"If you did NOT request this change, cancel it immediately using the link below and change your password:\r\n" + cancelLink + "\r\n"
		}
		return "Alerta de segurança: alteração de e-mail solicitada — " + realmName,
			"Recebemos uma solicitação para alterar o endereço de e-mail da sua conta em " + realmName + " para " + newEmail + ".\r\n\r\n" +
				"Se foi você quem solicitou, nenhuma ação é necessária neste e-mail: basta confirmar pelo link enviado ao novo endereço.\r\n\r\n" +
				"Se você NÃO reconhece esta solicitação, cancele imediatamente pelo link abaixo e altere sua senha:\r\n" + cancelLink + "\r\n"
	case "email_change_completed":
		newEmail, _ := payload["new_email"].(string)
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		if locale == "en" {
			return "Your account e-mail was changed — " + realmName,
				"The e-mail address of your " + realmName + " account was changed to " + newEmail + ". This address no longer gives access to the account.\r\n\r\n" +
					"If this was you, no action is needed.\r\n\r\n" +
					"If you do NOT recognize this change, contact the administrator of " + realmName + " immediately to recover your account.\r\n"
		}
		return "O e-mail da sua conta foi alterado — " + realmName,
			"O endereço de e-mail da sua conta em " + realmName + " foi alterado para " + newEmail + ". Este endereço não dá mais acesso à conta.\r\n\r\n" +
				"Se foi você, nenhuma ação é necessária.\r\n\r\n" +
				"Se você NÃO reconhece esta alteração, procure imediatamente o administrador de " + realmName + " para recuperar sua conta.\r\n"
	case "mfa_activated":
		realmName, _ := payload["realm"].(string)
		locale, _ := payload["locale"].(string)
		if locale == "en" {
			return "Authenticator app activated — " + realmName,
				"An authenticator app was activated as the second sign-in factor of your " + realmName + " account.\r\n\r\n" +
					"If this was you, no action is needed.\r\n\r\n" +
					"If you do NOT recognize this, someone may know your password: reset it now and contact the administrator of " + realmName + ".\r\n"
		}
		return "Aplicativo autenticador ativado — " + realmName,
			"Um aplicativo autenticador foi ativado como segundo fator de acesso da sua conta em " + realmName + ".\r\n\r\n" +
				"Se foi você, nenhuma ação é necessária.\r\n\r\n" +
				"Se você NÃO reconhece esta ativação, alguém pode conhecer sua senha: redefina-a agora e procure o administrador de " + realmName + ".\r\n"
	default:
		return "Identra security notification", "Notification: " + name
	}
}

// HeaderSafe strips CR and LF so values cannot inject additional mail headers.
func HeaderSafe(v string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(v)
}

// TruncateErr bounds error messages persisted in outbox status columns.
func TruncateErr(s string) string {
	if len(s) > 240 {
		return s[:240]
	}
	return s
}

// DotStuffSafe normalizes bare line feeds for SMTP DATA transmission.
func DotStuffSafe(body string) string {
	s := strings.ReplaceAll(body, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}
