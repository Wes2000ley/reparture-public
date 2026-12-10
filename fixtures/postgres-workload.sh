#!/usr/bin/env bash
set -euo pipefail

# Stage the stock Fedora PostgreSQL packages into the disposable production
# filesystem. Inside the guest, exercise and verify a locally durable ledger.
usage() {
    cat >&2 <<'TEXT'
Usage:
  postgres-workload.sh stage ROOT_DIRECTORY
  postgres-workload.sh init [RUN_ID]
  postgres-workload.sh exercise [SECONDS] [RUN_ID]
  postgres-workload.sh verify [RUN_ID]
  postgres-workload.sh stop
  postgres-workload.sh cycle [SECONDS] [RUN_ID]

The host-only stage command targets a disposable Fedora 45 guest root.
TEXT
    exit 2
}

require_root() {
    [[ $EUID == 0 ]] || { echo 'postgres fixture commands require root' >&2; exit 1; }
}

guest_command() {
    require_root
    [[ -x /usr/bin/psql && -x /usr/bin/postgres ]] || {
        echo 'PostgreSQL is missing from the disposable guest' >&2
        exit 1
    }
    [[ -f /etc/passwd && -f /etc/group ]] || {
        echo 'the guest passwd and group databases are missing' >&2
        exit 1
    }
    id postgres >/dev/null
}

stage() {
    require_root
    (( $# == 1 )) || usage
    local root
    root=$(realpath -e "$1")
    [[ -d $root/usr && -d $root/etc && -d $root/var ]] || {
        echo 'ROOT_DIRECTORY must be the mounted disposable production filesystem' >&2
        exit 1
    }
    install -d "$root/etc" "$root/var/lib" "$root/var/cache" "$root/var/log" \
        "$root/tmp" "$root/proc" "$root/sys" "$root/dev" "$root/run" "$root/usr/local/libexec"
    touch "$root/etc/passwd" "$root/etc/group"
    if [[ ! -x $root/usr/bin/postgres ]]; then
        dnf -y --use-host-config --installroot="$root" --releasever=45 \
            --setopt=install_weak_deps=False --setopt=tsflags=nodocs \
            install postgresql-server postgresql postgresql-contrib
    fi
    install -m 0755 "$0" "$root/usr/local/libexec/repart-postgres"
    du -sh "$root/var/lib/pgsql" "$root/usr/bin/postgres"
}

data=/var/lib/pgsql/data
socket_dir=/run/postgresql
run_id_default=repart-fixture
duration_default=8

validate_run_id() {
    [[ $1 =~ ^[a-zA-Z0-9_-]{1,40}$ ]] || {
        echo 'RUN_ID must contain only letters, digits, underscores, and hyphens' >&2
        exit 2
    }
}

as_postgres() {
    runuser -u postgres -- "$@"
}

check_server_owner() {
    local pid expected_uid actual_uid
    pid=$(head -n 1 "$data/postmaster.pid")
    [[ $pid =~ ^[1-9][0-9]*$ ]] || {
        echo 'PostgreSQL has no valid postmaster PID record' >&2
        return 1
    }
    expected_uid=$(id -u postgres)
    actual_uid=$(stat -c %u "/proc/$pid")
    [[ $actual_uid == "$expected_uid" ]] || {
        echo "PostgreSQL runs as UID $actual_uid, expected the persisted postgres UID $expected_uid" >&2
        return 1
    }
}

ready() {
    as_postgres /usr/bin/pg_isready -q -h "$socket_dir" -p 5432
}

start_server() {
    install -d -o postgres -g postgres -m 0700 "$socket_dir" /var/log/repart-postgres
    install -d -o postgres -g postgres -m 0700 "$data"
    if ready; then
        check_server_owner
        return
    fi
    if [[ ! -s $data/PG_VERSION ]]; then
        as_postgres /usr/bin/initdb --data-checksums --locale=C --encoding=UTF8 \
            --auth-local=peer --auth-host=reject -D "$data"
    fi
    if ! as_postgres /usr/bin/pg_ctl -D "$data" \
        -l /var/log/repart-postgres/server.log \
        -o "-k $socket_dir -p 5432 -c listen_addresses='' -c fsync=on -c synchronous_commit=on -c full_page_writes=on" \
        -w start; then
        cat /var/log/repart-postgres/server.log >&2
        return 1
    fi
    as_postgres /usr/bin/psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p 5432 -d postgres <<'SQL'
CREATE EXTENSION IF NOT EXISTS amcheck;
CREATE TABLE IF NOT EXISTS repart_fixture_ack (
    run_id text NOT NULL,
    sequence bigint NOT NULL,
    payload_hash text NOT NULL,
    PRIMARY KEY (run_id, sequence)
);
SQL
    check_server_owner
}

stop_server() {
    if ready; then
        as_postgres /usr/bin/pg_ctl -D "$data" -m fast -w stop
    fi
}

exercise() {
    local seconds=$1 run_id=$2 deadline sequence response hash
    [[ $seconds =~ ^[1-9][0-9]?$ ]] || {
        echo 'SECONDS must be between 1 and 99' >&2
        exit 2
    }
    validate_run_id "$run_id"
    start_server
    sequence=$(as_postgres /usr/bin/psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p 5432 \
        -d postgres -Atq \
        -c "SELECT COALESCE(MAX(sequence), 0) FROM repart_fixture_ack WHERE run_id = '$run_id'")
    deadline=$((SECONDS + seconds))
    while (( SECONDS < deadline )); do
        sequence=$((sequence + 1))
        hash=$(printf '%s:%s' "$run_id" "$sequence" | sha256sum | cut -d ' ' -f 1)
        response=$(as_postgres /usr/bin/psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p 5432 \
            -d postgres -Atq \
            -c "INSERT INTO repart_fixture_ack VALUES ('$run_id', $sequence, '$hash') RETURNING sequence")
        [[ $response == "$sequence" ]] || {
            echo "PostgreSQL did not acknowledge sequence $sequence" >&2
            exit 1
        }
        # psql must return successfully before this durable-commit record appears.
        printf 'REPART_PG_ACK %s %s %s\n' "$run_id" "$sequence" "$hash"
        sleep 0.12
    done
}

verify() {
    local run_id=$1 summary
    validate_run_id "$run_id"
    start_server
    summary=$(as_postgres /usr/bin/psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p 5432 \
        -d postgres -Atq \
        -c "SELECT count(*) || '|' || COALESCE(min(sequence), 0) || '|' || COALESCE(max(sequence), 0) || '|' || COALESCE(bool_and(payload_hash = encode(sha256(convert_to(run_id || ':' || sequence::text, 'UTF8')), 'hex')), true) FROM repart_fixture_ack WHERE run_id = '$run_id'")
    local count minimum maximum checksums
    IFS='|' read -r count minimum maximum checksums <<< "$summary"
    [[ $checksums == true && ( $count == 0 || ( $minimum == 1 && $maximum == "$count" ) ) ]] || {
        echo "PostgreSQL ledger is incomplete or corrupt: $summary" >&2
        exit 1
    }
    local index_result
    index_result=$(as_postgres /usr/bin/psql -X -v ON_ERROR_STOP=1 -h "$socket_dir" -p 5432 \
        -d postgres -Atq -c "SELECT bt_index_check('repart_fixture_ack_pkey')")
    [[ -z $index_result ]] || {
        echo "PostgreSQL amcheck reported an error: $index_result" >&2
        exit 1
    }
    stop_server
    as_postgres /usr/bin/pg_checksums --check --pgdata "$data"
    printf 'REPART_PG_VERIFY %s uid=%s rows=%s first=%s last=%s checksums=passed amcheck=passed\n' \
        "$run_id" "$(id -u postgres)" "$count" "$minimum" "$maximum"
    start_server
}

main() {
    (( $# > 0 )) || usage
    local action=$1
    shift
    if [[ $action == stage ]]; then
        stage "$@"
        return
    fi
    guest_command
    case $action in
        init)
            (( $# <= 1 )) || usage
            local run_id=${1:-$run_id_default}
            validate_run_id "$run_id"
            start_server
            printf 'REPART_PG_READY %s uid=%s\n' "$run_id" "$(id -u postgres)"
            ;;
        exercise)
            (( $# <= 2 )) || usage
            exercise "${1:-$duration_default}" "${2:-$run_id_default}"
            ;;
        verify)
            (( $# <= 1 )) || usage
            verify "${1:-$run_id_default}"
            ;;
        stop)
            (( $# == 0 )) || usage
            stop_server
            printf 'REPART_PG_STOPPED\n'
            ;;
        cycle)
            (( $# <= 2 )) || usage
            local run_id=${2:-$run_id_default}
            start_server
            exercise "${1:-$duration_default}" "$run_id"
            verify "$run_id"
            stop_server
            printf 'REPART_PG_CYCLE_COMPLETE %s\n' "$run_id"
            ;;
        *)
            usage
            ;;
    esac
}

main "$@"
