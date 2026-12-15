#!/bin/bash
# Laboratoriya topologiyasi: 4 ta tarmoq nomlar fazosi (network namespace)
#   wan  (203.0.113.66)  --eth0-- fw --eth1-- lan (192.168.10.20)
#                                    --eth2-- dmz (172.16.20.10)
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "Xato: laboratoriya uchun root huquqi kerak (sudo bilan ishga tushiring)." >&2
    exit 1
fi
for cmd in ip iptables-restore python3 awk cut grep; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "Xato: '$cmd' buyrug'i topilmadi." >&2; exit 1; }
done
for ns in fw wan lan dmz; do
    if ip netns list | awk '{print $1}' | grep -Fxq "$ns"; then
        echo "Xato: '$ns' nomli network namespace allaqachon mavjud. Mavjud namespace o'chirilmadi; avval uni qo'lda tekshirib, kerak bo'lmasa o'chiring." >&2
        exit 1
    fi
done
for ns in fw wan lan dmz; do ip netns add $ns; ip -n $ns link set lo up; done

ip link add eth0 netns fw type veth peer name eth0 netns wan
ip link add eth1 netns fw type veth peer name eth0 netns lan
ip link add eth2 netns fw type veth peer name eth0 netns dmz

ip -n fw addr add 203.0.113.1/24 dev eth0
ip -n fw addr add 192.168.10.1/24 dev eth1
ip -n fw addr add 172.16.20.1/24 dev eth2
ip -n wan addr add 203.0.113.66/24 dev eth0
ip -n lan addr add 192.168.10.20/24 dev eth0
ip -n dmz addr add 172.16.20.10/24 dev eth0
for ns in fw wan lan dmz; do for i in $(ip -n $ns -o link | awk -F': ' '{print $2}' | cut -d@ -f1 | grep eth); do ip -n $ns link set $i up; done; done

ip -n wan route add 192.168.10.0/24 via 203.0.113.1
ip -n wan route add 172.16.20.0/24 via 203.0.113.1
ip -n lan route add default via 192.168.10.1
ip -n dmz route add default via 172.16.20.1
ip netns exec fw sysctl -qw net.ipv4.ip_forward=1

# Faqat izolyatsiyalangan laboratoriya namespace ichiga ataylab zaif namunaviy qoidalarni yuklaydi.
ip netns exec fw iptables-restore < "$DIR/rules_before.v4"

# Xizmatlar
ip netns exec fw  python3 "$DIR/listeners.py" tcp:22,23,8080 udp:161 >/dev/null 2>&1 &
ip netns exec dmz python3 "$DIR/listeners.py" tcp:22,80,443,3306 >/dev/null 2>&1 &
ip netns exec lan python3 "$DIR/listeners.py" tcp:445,3389 >/dev/null 2>&1 &
sleep 1
echo "Laboratoriya tayyor"
