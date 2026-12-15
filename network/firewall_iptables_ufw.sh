#!/usr/bin/env bash
# ==============================================================================
# CargoVault B2B Logistics Portal — Host & Gateway Firewall Rules (iptables + UFW)
# Task 4 Deliverable (Defense-in-Depth complementing Cisco ASA perimeter)
# ==============================================================================
set -euo pipefail

configure_dmz_waf_ufw() {
  ufw --force reset
  ufw default deny incoming
  ufw default deny outgoing
  ufw default deny routed

  ufw allow in on eth0 to 172.16.10.10 port 443 proto tcp comment "TLS1.3 Logistics WAF Ingress"
  ufw allow out on eth1 to 10.10.20.10 port 8443 proto tcp comment "To Partner Auth/RBAC API"
  ufw allow out on eth1 to 10.10.20.20 port 8443 proto tcp comment "To Customs/Tracking/Pay API"
  ufw allow out on eth1 to 10.10.40.10 port 514 proto udp comment "Syslog to SIEM"
  ufw allow in on eth1 from 10.10.40.0/24 to 172.16.10.10 port 22 proto tcp comment "Mgmt SSH"
  ufw --force enable
}

configure_app_zone_iptables() {
  iptables -F
  iptables -X
  iptables -P INPUT DROP
  iptables -P FORWARD DROP
  iptables -P OUTPUT DROP

  iptables -A INPUT -i lo -j ACCEPT
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  iptables -A INPUT -m conntrack --ctstate INVALID -j DROP

  iptables -A INPUT -p tcp -s 172.16.10.10 --dport 8443 \
    -m conntrack --ctstate NEW -m limit --limit 200/sec --limit-burst 400 -j ACCEPT

  iptables -A OUTPUT -p tcp -d 10.10.30.10 --dport 5432 -m conntrack --ctstate NEW -j ACCEPT
  iptables -A OUTPUT -p tcp -d 10.10.30.20 --dport 8200 -m conntrack --ctstate NEW -j ACCEPT
  iptables -A OUTPUT -p udp -d 10.10.40.10 --dport 514 -j ACCEPT

  iptables -A INPUT -j LOG --log-prefix "[CARGOVAULT_APP_DROP] " --log-level 4
  iptables -A INPUT -j DROP
}

configure_data_zone_iptables() {
  iptables -F
  iptables -P INPUT DROP
  iptables -P FORWARD DROP
  iptables -P OUTPUT DROP

  iptables -A INPUT -i lo -j ACCEPT
  iptables -A OUTPUT -o lo -j ACCEPT
  iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

  iptables -A INPUT -s 203.0.113.0/24 -j LOG --log-prefix "[CRITICAL_EXT_TO_CUSTOMS_DB] " --log-level 2
  iptables -A INPUT -s 203.0.113.0/24 -j DROP
  iptables -A INPUT -s 172.16.10.0/24 -j LOG --log-prefix "[CRITICAL_DMZ_TO_CUSTOMS_DB] " --log-level 2
  iptables -A INPUT -s 172.16.10.0/24 -j DROP

  iptables -A INPUT -p tcp -s 10.10.20.10 --dport 5432 -m conntrack --ctstate NEW -j ACCEPT
  iptables -A INPUT -p tcp -s 10.10.20.20 --dport 5432 -m conntrack --ctstate NEW -j ACCEPT
  iptables -A OUTPUT -p udp -d 10.10.40.10 --dport 514 -j ACCEPT
}

echo "Run individual profile functions on respective logistics zone hosts."
