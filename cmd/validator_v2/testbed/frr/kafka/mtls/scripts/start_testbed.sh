#!/usr/bin/env bash
set -euo pipefail

compose_file=${COMPOSE_FILE:-./cmd/validator_v2/testbed/frr/kafka/mtls/test_bed_frr_kafka_mtls.yaml}

assert_collector_absent() {
    local collector
    collector=$(docker compose -f "$compose_file" ps --all --quiet gobmp)
    if [[ -n "$collector" ]]; then
        echo "gobmp exists before FRR readiness; refusing an early BMP connection" >&2
        return 1
    fi
}

assert_collector_absent
# The local Kafka listener uses short-lived broker and client certificates
# signed by a generated test CA. Private keys remain ignored by Git; the broker
# key is copied into a read-only Docker volume with restricted permissions.
bash ./build/generate_kafka_test_certs.sh
docker compose -f "$compose_file" run --rm --no-deps kafka-cert-init
# FRR depends_on gobmp in this Compose file. Explicit prerequisites and
# --no-deps are required to keep BMP disconnected until FRR and bgpinjector
# have established their BGP session.
docker compose -f "$compose_file" up --detach --no-deps zoo kafka frr-1 bgpinjector
assert_collector_absent

# The outer timeout owns the complete readiness budget, including blocked CLI
# calls. Foreground mode keeps queries in the caller's cancellation process group.
if timeout --foreground 120s bash -s <<'READY'
set -euo pipefail

router_ready() {
    local router=$1 peer=$2 status summary
    if ! status=$(timeout --foreground 5s docker exec "$router" vtysh -c 'show watchfrr'); then
        echo "Failed to query current watchfrr status on $router" >&2
        return 1
    fi
    if ! awk '
        { sub(/\r$/, "") }
        /^watchfrr global phase: Idle$/ { idle = 1 }
        $1 == "zebra" || $1 == "bgpd" || $1 == "staticd" {
            if (NF == 2 && $2 == "Up") up[$1] = 1
            else bad = 1
        }
        /restart running|restarting in/ { bad = 1 }
        END { exit !(idle && up["zebra"] && up["bgpd"] && up["staticd"] && !bad) }
    ' <<< "$status"; then
        printf 'FRR daemons not ready on %s:\n%s\n' "$router" "$status" >&2
        return 1
    fi
    if ! summary=$(timeout --foreground 5s docker exec "$router" vtysh -c 'show bgp ipv4 unicast summary json'); then
        echo "Failed to query current BGP status on $router" >&2
        return 1
    fi
    if ! jq -e --arg peer "$peer" '.peers[$peer].state == "Established"' <<< "$summary" > /dev/null; then
        printf 'BGP adjacency not ready on %s:\n%s\n' "$router" "$summary" >&2
        return 1
    fi
}

until router_ready frr-1 10.2.1.5; do
    sleep 2
done
READY
then
    echo "FRR, bgpinjector, and their BGP adjacency are ready"
else
    status=$?
    echo "FRR readiness failed; gobmp has not been started" >&2
    exit "$status"
fi

before=$(docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' frr-1)
if ! awk 'NF != 3 { bad = 1 } END { exit bad || NR != 1 }' <<< "$before"; then
    echo "Invalid FRR container identity snapshot" >&2
    exit 1
fi

docker compose -f "$compose_file" up --detach --no-deps --no-recreate gobmp

after=$(docker inspect --format '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' frr-1)
if [[ "$before" != "$after" ]]; then
    printf 'FRR container identity changed while starting gobmp:\nbefore:\n%s\nafter:\n%s\n' "$before" "$after" >&2
    exit 1
fi
echo "gobmp started without recreating or restarting the FRR containers"
