#!/bin/bash
GREEN='\033[0;32m'
RED='\033[0;31m'
NC='\033[0m'

if [ "$EUID" -ne 0 ]; then 
    echo -e "${RED}ERROR: Run as root (sudo)${NC}"
    exit 1
fi

INTERFACE=$(ip route | grep default | awk '{print $5}' | head -1)

clear_tc() {
    tc qdisc del dev $INTERFACE root 2>/dev/null
    echo -e "${GREEN}✓ TC cleared${NC}"
    exit 0
}

set_network() {
    local latency_ms=$1
    local bandwidth_mbps=$2
    
    tc qdisc del dev $INTERFACE root 2>/dev/null
    tc qdisc add dev $INTERFACE root handle 1: htb default 10
    tc class add dev $INTERFACE parent 1: classid 1:10 htb rate ${bandwidth_mbps}mbit
    tc qdisc add dev $INTERFACE parent 1:10 handle 10: netem delay ${latency_ms}ms
    
    echo -e "${GREEN}✓ TC cleared${NC}"
    echo -e "${GREEN}✓ Network configured:${NC}"
    echo "  Latency: ${latency_ms}ms"
    echo "  Bandwidth: ${bandwidth_mbps} Mbps"
    exit 0
}

case "${1:-help}" in
    set)
        set_network "$2" "$3"
        ;;
    clear)
        clear_tc
        ;;
    *)
        echo "Usage: sudo $0 set <latency_ms> <bandwidth_mbps>"
        echo "       sudo $0 clear"
        exit 1
        ;;
esac
