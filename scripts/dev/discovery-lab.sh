#!/usr/bin/env bash
# The discovery test lab: a private network in Linux network namespaces, used to
# record the Phase 8 fixtures (tests/fixtures/network). Development only.
#
#   sudo scripts/dev/discovery-lab.sh        # build it
#   sudo scripts/dev/discovery-lab.sh down   # remove it
#
# Needs root, iproute2, snmpd and lldpd. Everything it creates lives in two
# namespaces (lab-r1, lab-h1) and one bridge (labbr0, 10.77.0.0/24) on this
# machine: no packet leaves it. Logs and state go to $LAB_DIR.
set -e
L="${LAB_DIR:-/tmp/omniosint-discovery-lab}"
mkdir -p "$L"
down() {
  for p in $(cat $L/pids 2>/dev/null); do kill $p 2>/dev/null || true; done; rm -f $L/pids
  pkill -x lldpd 2>/dev/null || true; [ -f $L/snmpd.pid ] && kill $(cat $L/snmpd.pid) 2>/dev/null || true
  for n in lab-r1 lab-h1; do ip netns del $n 2>/dev/null || true; done
  ip link del labbr0 2>/dev/null || true
}
if [ "$1" = down ]; then down; exit 0; fi
down; mkdir -p /run/omnilab; chmod 755 /run/omnilab
ip link add labbr0 type bridge; echo 0x4000 > /sys/class/net/labbr0/bridge/group_fwd_mask || true
ip addr add 10.77.0.1/24 dev labbr0; ip link set labbr0 up
for n in r1 h1; do
  ip netns add lab-$n
  ip link add br-$n type veth peer name eth0 netns lab-$n
  ip link set br-$n master labbr0 up
  ip -n lab-$n link set lo up
done
ip -n lab-r1 addr add 10.77.0.2/24 dev eth0; ip -n lab-r1 link set eth0 address 02:77:00:00:00:02 up
ip -n lab-h1 addr add 10.77.0.3/24 dev eth0; ip -n lab-h1 link set eth0 address 02:77:00:00:00:03 up
# point-to-point link r1 <-> h1
ip link add r1-h1 netns lab-r1 type veth peer name h1-r1 netns lab-h1
ip -n lab-r1 addr add 10.77.1.1/30 dev r1-h1; ip -n lab-r1 link set r1-h1 address 02:77:01:00:00:01 up
ip -n lab-h1 addr add 10.77.1.2/30 dev h1-r1; ip -n lab-h1 link set h1-r1 address 02:77:01:00:00:02 up
ip netns exec lab-r1 sysctl -qw net.ipv4.ip_forward=1
cat > $L/snmpd.conf <<C
agentAddress udp:10.77.0.2:161
rocommunity omni-lab-ro 10.77.0.0/24
sysName lab-r1
sysLocation Test lab (network namespace)
sysServices 78
master agentx
agentXSocket /run/omnilab/agentx-r1
C
ip netns exec lab-r1 snmpd -Lf $L/snmpd.log -C -c $L/snmpd.conf -p $L/snmpd.pid
sleep 1
ip netns exec lab-r1 lldpd -u /run/omnilab/lldpd-r1.sock -x -X /run/omnilab/agentx-r1 -S "OmniOSINT test lab router" -M 4 -I eth0,r1-h1 2>$L/lldpd-r1.log &
echo $! >> $L/pids
ip netns exec lab-h1 lldpd -u /run/omnilab/lldpd-h1.sock -S "OmniOSINT test lab host" -I eth0,h1-r1 2>$L/lldpd-h1.log &
echo $! >> $L/pids
ip netns exec lab-h1 python3 -m http.server 80 --bind 10.77.0.3 >/dev/null 2>&1 &
echo $! >> $L/pids
ip netns exec lab-h1 python3 -c "import socket,time;s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1);s.bind(('10.77.0.3',22));s.listen();time.sleep(10**6)" &
echo $! >> $L/pids
echo up
