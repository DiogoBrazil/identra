#!/usr/bin/env bash
# Creates .env and ./secrets for compose.prod.yml + compose.vps.yml. Existing files are kept:
# changing a password file does not change the database role (docs/OPERATIONS.md §1).
set -euo pipefail
cd "$(dirname "$0")/.."

[[ -e .env ]] || (umask 077 && cp .env.production.example .env)
mkdir -p secrets
# The directory keeps other host users out; the files are readable inside the containers, which
# run as other users.
chmod 0700 secrets

put() { # file, content
	if [[ -e "secrets/$1" ]]; then echo "kept    secrets/$1"; return; fi
	printf '%s\n' "$2" >"secrets/$1"
	chmod 0644 "secrets/$1"
	echo "created secrets/$1"
}
put pg_superuser_password.txt "$(openssl rand -hex 32)"
put identra_migrator_password.txt "$(openssl rand -hex 32)"
put identra_app_password.txt "$(openssl rand -hex 32)"
put identra_migrator_dsn.txt "postgres://identra_migrator:$(<secrets/identra_migrator_password.txt)@postgres:5432/identra"
put identra_app_dsn.txt "postgres://identra_app:$(<secrets/identra_app_password.txt)@postgres:5432/identra"
put identra_master_key.txt "$(openssl rand -base64 32)"
put identra_admin_password.txt "$(openssl rand -hex 16)"
put smtp_password.txt ""

[[ -n $(tr -d '[:space:]' <secrets/smtp_password.txt) ]] || echo "TODO: write the SMTP app password to secrets/smtp_password.txt"
echo "Keep a copy of secrets/identra_master_key.txt outside this server: backups are useless without it."
