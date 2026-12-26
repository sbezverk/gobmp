#!/usr/bin/bash

cn=$1
router_cn=${2:-xr-1}
router_ip=${3:-10.1.1.3}
publisher=${4:-Kafka}
cid=$(docker ps --filter "name=${cn}" --format '{{.ID}}' | head -1)

if [[ ${cid} == "" ]]; then
        echo "no container ${cn} detected"
        exit 1
fi

echo "Container id: ${cid}"

done=false
found=false
i=0

while [ ${done} == false ]; do

        msg=$(docker logs ${cid} 2>&1 | grep "${publisher} publisher has been successfully initialized")
        if [[ ${msg} != "" ]]; then
                done=true
                found=true
        else
                i=$((i+1))
                if [[ ${i} -eq 12 ]]; then
                        done=true
                else
                        sleep 10;
                fi
        fi
done

if [[ ${found} == true ]]; then
        echo "successfully connected to kafka"
else
        echo "container ${cn} failed to connect to kafka, check container logs..."
        docker logs ${cid}
        exit 1
fi

done=false
found=false
i=0

while [ ${done} == false ]; do

        msg=$(docker logs ${cid} 2>&1 | grep "client ${router_ip}")
        if [[ ${msg} != "" ]]; then
                done=true
                found=true
        else
                i=$((i+1))
                if [[ ${i} -eq 24 ]]; then
                        done=true
                else
                        sleep 10;
                fi
        fi
done

if [[ ${found} == true ]]; then
        echo "bmp session with ${router_ip} came up"
else
    echo "container ${cn} failed to establish bmp session with ${router_ip}, check gobmp and ${router_cn} containers' logs..."
	docker logs ${cid}
	docker logs "${router_cn}"
        exit 1
fi 

exit 0
