#!/usr/bin/env bash
set -euo pipefail

# Explicit overrides are a pair. Never mix an external connection with a generated one.
if [[ -n ${TEST_APP_DSN:-} || -n ${TEST_MIGRATOR_DSN:-} ]]; then
    if [[ -z ${TEST_APP_DSN:-} || -z ${TEST_MIGRATOR_DSN:-} ]]; then
        echo 'Set both TEST_APP_DSN and TEST_MIGRATOR_DSN or neither.' >&2
        exit 2
    fi
    export IDENTRA_TEST_DATABASE_URL="$TEST_APP_DSN"
    export IDENTRA_TEST_MIGRATOR_DATABASE_URL="$TEST_MIGRATOR_DSN"
else
    container=$(docker create --label identra.test=integration \
        -p 127.0.0.1::5432 \
        -e POSTGRES_DB=identra -e POSTGRES_PASSWORD=postgres_dev_password \
        -v "$PWD/deploy/postgres/init-roles.sql:/docker-entrypoint-initdb.d/01-init-roles.sql:ro" \
        postgres:19-alpine)
    trap 'docker rm --force --volumes "$container" >/dev/null' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP

    docker start "$container" >/dev/null
    # The entrypoint's temporary server only listens on a Unix socket during init.
    deadline=$((SECONDS + 60))
    until docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres -d postgres; do
        if (( SECONDS >= deadline )) || [[ $(docker inspect -f '{{.State.Running}}' "$container") != true ]]; then
            docker logs "$container" >&2
            echo 'Integration PostgreSQL did not become ready.' >&2
            exit 1
        fi
        sleep 0.5
    done

    # Copy the empty database with its schema grants before any migrations run.
    docker exec "$container" psql -X -U postgres -d postgres -v ON_ERROR_STOP=1 \
        -c 'CREATE DATABASE identra_rotation TEMPLATE identra' >/dev/null
    address=$(docker port "$container" 5432/tcp)
    app="postgres://identra_app:identra_app_dev_password@$address"
    migrator="postgres://identra_migrator:identra_migrator_dev_password@$address"
    export IDENTRA_TEST_DATABASE_URL="$app/identra?sslmode=disable"
    export IDENTRA_TEST_MIGRATOR_DATABASE_URL="$migrator/identra?sslmode=disable"
    export IDENTRA_ROTATION_DATABASE_URL="$app/identra_rotation?sslmode=disable"
    export IDENTRA_ROTATION_MIGRATOR_DATABASE_URL="$migrator/identra_rotation?sslmode=disable"
fi

bash ./scripts/go-test.sh -count=1 -race ./tests/integration/...
