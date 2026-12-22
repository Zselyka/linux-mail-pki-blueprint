#!/usr/bin/env python3
"""Enterprise Cisco Australia Branch VLSM & IP Addressing Plan Verifier.

Validates the refactored Australia Branch network topology using Python's
standard-library ``ipaddress`` module (zero external dependencies):

  1. Strict CIDR alignment & pairwise non-overlap across all VLAN VLSM subnets
     (VLAN 40: 192.168.30.0/27, VLAN 50: 192.168.30.32/27, VLAN 60: 192.168.30.64/27)
     plus OSPF Area 0 WAN transit (/30) and Loopback (/32) prefixes.
  2. RFC 1918 private addressing hygiene (no accidental public IP space).
  3. Strict containment of every Router-on-a-Stick gateway, HSRP VIP, switch SVI,
     DHCP server, WLC, LWAP, and wired/wireless endpoint inside its assigned subnet
     with zero network/broadcast collisions and zero duplicate IPs.
  4. DHCP pool boundary integrity (192.168.30.77 - 192.168.30.93) ensuring zero
     overlap with static assignments, HSRP VIP (.94), or broadcast (.95).
  5. Built-in negative regression self-tests proving the verifier catches real
     defects (including the historical WLC .67 vs IT-PC2 collision and DHCP
     19-lease overrun into HSRP VIP .94 / broadcast .95).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from dataclasses import dataclass, field


@dataclass(frozen=True)
class VlanSegment:
    vlan_id: int
    name: str
    cidr: str
    router_subif: str
    gateway_ip: str
    hsrp_vip: str


@dataclass(frozen=True)
class TransitSegment:
    name: str
    interface: str
    cidr: str
    local_ip: str


@dataclass(frozen=True)
class DeviceAssignment:
    hostname: str
    role: str
    vlan_id: int
    interface: str
    ip: str
    default_gateway: str
    allocation: str = "static"  # "static" or "dhcp"


@dataclass(frozen=True)
class DhcpPoolSpec:
    name: str
    vlan_id: int
    start_ip: str
    end_ip: str
    option43_wlc_ip: str
    gateway_ip: str


@dataclass
class AuditReport:
    errors: list[str] = field(default_factory=list)
    passed_checks: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0

    def check(self, condition: bool, pass_msg: str, fail_msg: str) -> None:
        if condition:
            self.passed_checks.append(pass_msg)
        else:
            self.errors.append(fail_msg)


# =============================================================================
# Authoritative Australia Branch Addressing Plan (Sanitized Production Baseline)
# =============================================================================
AU_VLANS: tuple[VlanSegment, ...] = (
    VlanSegment(
        vlan_id=40,
        name="DELIVERY_DEPT",
        cidr="192.168.30.0/27",
        router_subif="Fa0/0.40",
        gateway_ip="192.168.30.1",
        hsrp_vip="192.168.30.30",
    ),
    VlanSegment(
        vlan_id=50,
        name="MANAGEMENT_DEPT",
        cidr="192.168.30.32/27",
        router_subif="Fa0/0.50",
        gateway_ip="192.168.30.33",
        hsrp_vip="192.168.30.62",
    ),
    VlanSegment(
        vlan_id=60,
        name="IT_WIRELESS",
        cidr="192.168.30.64/27",
        router_subif="Fa0/0.60",
        gateway_ip="192.168.30.65",
        hsrp_vip="192.168.30.94",
    ),
)

AU_TRANSITS: tuple[TransitSegment, ...] = (
    TransitSegment(
        name="WAN_P2P_HQ",
        interface="Serial2/0",
        cidr="10.255.1.0/30",
        local_ip="10.255.1.1",
    ),
    TransitSegment(
        name="WAN_P2P_SERVICES",
        interface="Serial3/0",
        cidr="10.255.1.4/30",
        local_ip="10.255.1.5",
    ),
    TransitSegment(
        name="OSPF_ROUTER_ID",
        interface="Loopback0",
        cidr="10.255.0.30/32",
        local_ip="10.255.0.30",
    ),
)

AU_DEVICES: tuple[DeviceAssignment, ...] = (
    # --- VLAN 40: Delivery Department (AU-SW-01 Fa0/1 - Fa0/8) ---
    *(
        DeviceAssignment(
            hostname=f"AU-DELIVERY-PC{i}",
            role="workstation",
            vlan_id=40,
            interface=f"AU-SW-01:Fa0/{i}",
            ip=f"192.168.30.{1 + i}",
            default_gateway="192.168.30.1",
            allocation="static",
        )
        for i in range(1, 9)
    ),
    # --- VLAN 50: Management Department (AU-SW-01 Fa0/9 - Fa0/16 + Switch SVIs) ---
    *(
        DeviceAssignment(
            hostname=f"AU-MGMT-PC{i}",
            role="workstation",
            vlan_id=50,
            interface=f"AU-SW-01:Fa0/{8 + i}",
            ip=f"192.168.30.{33 + i}",
            default_gateway="192.168.30.33",
            allocation="static",
        )
        for i in range(1, 9)
    ),
    DeviceAssignment(
        hostname="AU-SW-01",
        role="switch_svi",
        vlan_id=50,
        interface="Vlan50",
        ip="192.168.30.60",
        default_gateway="192.168.30.62",
        allocation="static",
    ),
    DeviceAssignment(
        hostname="AU-SW-02",
        role="switch_svi",
        vlan_id=50,
        interface="Vlan50",
        ip="192.168.30.61",
        default_gateway="192.168.30.62",
        allocation="static",
    ),
    # --- VLAN 60: IT Wired Workstations (AU-SW-02 Fa0/1 - Fa0/4) ---
    *(
        DeviceAssignment(
            hostname=f"AU-IT-PC{i}",
            role="workstation",
            vlan_id=60,
            interface=f"AU-SW-02:Fa0/{i}",
            ip=f"192.168.30.{65 + i}",
            default_gateway="192.168.30.65",
            allocation="static",
        )
        for i in range(1, 5)
    ),
    # --- VLAN 60: Infrastructure Services (DHCP, WLC, LWAP0) ---
    DeviceAssignment(
        hostname="AU-DHCP-SRV",
        role="dhcp_server",
        vlan_id=60,
        interface="AU-SW-02:Fa0/5",
        ip="192.168.30.70",
        default_gateway="192.168.30.65",
        allocation="static",
    ),
    DeviceAssignment(
        hostname="AU-WLC-01",
        role="wlc",
        vlan_id=60,
        interface="AU-SW-02:Gi0/1",
        ip="192.168.30.71",
        default_gateway="192.168.30.65",
        allocation="static",
    ),
    DeviceAssignment(
        hostname="AU-LWAP-0",
        role="lwap",
        vlan_id=60,
        interface="AU-SW-02:Gi0/2",
        ip="192.168.30.77",
        default_gateway="192.168.30.65",
        allocation="dhcp",
    ),
    # --- VLAN 60: Wireless Endpoints (DHCP Leases) ---
    DeviceAssignment(
        hostname="AU-SMARTPHONE-0",
        role="wireless_client",
        vlan_id=60,
        interface="WLAN:AU-IT-CORP",
        ip="192.168.30.79",
        default_gateway="192.168.30.65",
        allocation="dhcp",
    ),
    DeviceAssignment(
        hostname="AU-TABLET-0",
        role="wireless_client",
        vlan_id=60,
        interface="WLAN:AU-IT-CORP",
        ip="192.168.30.80",
        default_gateway="192.168.30.65",
        allocation="dhcp",
    ),
    DeviceAssignment(
        hostname="AU-SMARTPHONE-1",
        role="wireless_client",
        vlan_id=60,
        interface="WLAN:AU-IT-CORP",
        ip="192.168.30.84",
        default_gateway="192.168.30.65",
        allocation="dhcp",
    ),
    DeviceAssignment(
        hostname="AU-TABLET-1",
        role="wireless_client",
        vlan_id=60,
        interface="WLAN:AU-IT-CORP",
        ip="192.168.30.86",
        default_gateway="192.168.30.65",
        allocation="dhcp",
    ),
)

AU_DHCP_POOL = DhcpPoolSpec(
    name="AU_VLAN60_WLAN_POOL",
    vlan_id=60,
    start_ip="192.168.30.77",
    end_ip="192.168.30.93",
    option43_wlc_ip="192.168.30.71",
    gateway_ip="192.168.30.65",
)


def _is_usable_host(ip: ipaddress.IPv4Address, net: ipaddress.IPv4Network) -> bool:
    """Return True if ip is strictly inside net and neither network nor broadcast."""
    if net.prefixlen == 32:
        return ip == net.network_address
    return ip in net and ip != net.network_address and ip != net.broadcast_address


def verify_network_plan(
    vlans: tuple[VlanSegment, ...],
    transits: tuple[TransitSegment, ...],
    devices: tuple[DeviceAssignment, ...],
    dhcp_pool: DhcpPoolSpec,
) -> AuditReport:
    """Run all VLSM, containment, uniqueness, gateway, and DHCP safety checks."""
    report = AuditReport()

    vlan_nets: dict[int, ipaddress.IPv4Network] = {}
    vlan_meta: dict[int, VlanSegment] = {}
    all_named_nets: list[tuple[str, ipaddress.IPv4Network]] = []
    seen_ips: dict[ipaddress.IPv4Address, str] = {}

    def register_ip(ip: ipaddress.IPv4Address, owner: str) -> None:
        if ip in seen_ips:
            report.errors.append(
                f"Duplicate IP collision: {ip} assigned to both '{seen_ips[ip]}' and '{owner}'"
            )
        else:
            seen_ips[ip] = owner

    # 1. Parse and strictly align VLAN VLSM subnets
    for seg in vlans:
        try:
            net = ipaddress.IPv4Network(seg.cidr, strict=True)
        except ValueError as exc:
            report.errors.append(f"VLAN {seg.vlan_id} ({seg.name}) invalid CIDR '{seg.cidr}': {exc}")
            continue
        vlan_nets[seg.vlan_id] = net
        vlan_meta[seg.vlan_id] = seg
        all_named_nets.append((f"VLAN {seg.vlan_id} ({seg.name})", net))
        report.check(
            net.is_private,
            f"VLAN {seg.vlan_id} ({seg.cidr}) is RFC 1918 private space",
            f"VLAN {seg.vlan_id} ({seg.cidr}) is NOT RFC 1918 private space",
        )

    # 2. Parse WAN / Loopback transit subnets
    for tr in transits:
        try:
            net = ipaddress.IPv4Network(tr.cidr, strict=True)
            local_ip = ipaddress.IPv4Address(tr.local_ip)
        except ValueError as exc:
            report.errors.append(f"Transit {tr.name} invalid IP/CIDR: {exc}")
            continue
        all_named_nets.append((f"Transit {tr.name} ({tr.interface})", net))
        report.check(
            net.is_private,
            f"Transit {tr.name} ({tr.cidr}) is RFC 1918 private space",
            f"Transit {tr.name} ({tr.cidr}) uses non-private IP space",
        )
        report.check(
            _is_usable_host(local_ip, net),
            f"Transit {tr.name} {tr.interface} IP {local_ip} valid inside {net}",
            f"Transit {tr.name} {tr.interface} IP {local_ip} invalid for {net}",
        )
        register_ip(local_ip, f"AU-RTR-01:{tr.interface}")

    # 3. Pairwise VLSM non-overlap check across ALL subnets
    overlap_found = False
    for idx, (name_a, net_a) in enumerate(all_named_nets):
        for name_b, net_b in all_named_nets[idx + 1 :]:
            if net_a.overlaps(net_b):
                overlap_found = True
                report.errors.append(
                    f"Subnet overlap detected: {name_a} ({net_a}) overlaps {name_b} ({net_b})"
                )
    if not overlap_found:
        report.passed_checks.append(
            f"All {len(all_named_nets)} VLAN/WAN/Loopback subnets are strictly non-overlapping"
        )

    # 4. Validate Router-on-a-Stick Gateways and HSRP VIPs
    valid_gateways: dict[int, set[ipaddress.IPv4Address]] = {}
    for seg in vlans:
        net = vlan_nets.get(seg.vlan_id)
        if net is None:
            continue
        gw = ipaddress.IPv4Address(seg.gateway_ip)
        vip = ipaddress.IPv4Address(seg.hsrp_vip)

        report.check(
            _is_usable_host(gw, net),
            f"VLAN {seg.vlan_id} gateway {gw} ({seg.router_subif}) valid usable host in {net}",
            f"VLAN {seg.vlan_id} gateway {gw} collides with network/broadcast or outside {net}",
        )
        report.check(
            _is_usable_host(vip, net),
            f"VLAN {seg.vlan_id} HSRP VIP {vip} valid usable host in {net}",
            f"VLAN {seg.vlan_id} HSRP VIP {vip} collides with network/broadcast or outside {net}",
        )
        register_ip(gw, f"AU-RTR-01:{seg.router_subif} (GW)")
        register_ip(vip, f"AU-RTR-01:{seg.router_subif} (HSRP VIP)")
        valid_gateways[seg.vlan_id] = {gw, vip}

    # 5. Validate every infrastructure device and endpoint host
    static_ips_by_vlan: dict[int, dict[ipaddress.IPv4Address, str]] = {
        v.vlan_id: {} for v in vlans
    }
    for dev in devices:
        net = vlan_nets.get(dev.vlan_id)
        if net is None:
            report.errors.append(f"Device {dev.hostname} references unknown VLAN {dev.vlan_id}")
            continue

        ip = ipaddress.IPv4Address(dev.ip)
        gw = ipaddress.IPv4Address(dev.default_gateway)

        if ip not in net:
            report.errors.append(
                f"{dev.hostname} ({ip}) is outside assigned VLAN {dev.vlan_id} subnet {net}"
            )
        elif ip == net.network_address:
            report.errors.append(
                f"{dev.hostname} ({ip}) collides with VLAN {dev.vlan_id} network address {net.network_address}"
            )
        elif ip == net.broadcast_address:
            report.errors.append(
                f"{dev.hostname} ({ip}) collides with VLAN {dev.vlan_id} broadcast address {net.broadcast_address}"
            )
        else:
            report.passed_checks.append(
                f"{dev.hostname:<16} {str(ip):<15} strictly valid in VLAN {dev.vlan_id} ({net})"
            )

        if gw not in valid_gateways.get(dev.vlan_id, set()):
            report.errors.append(
                f"{dev.hostname} default gateway {gw} is not a valid router/HSRP gateway for VLAN {dev.vlan_id}"
            )

        register_ip(ip, f"{dev.hostname} ({dev.role})")
        if dev.allocation == "static":
            static_ips_by_vlan[dev.vlan_id][ip] = dev.hostname

    # 6. Validate DHCP pool bounds, Option 43, static/VIP exclusion, and dynamic lease coverage
    pool_net = vlan_nets.get(dhcp_pool.vlan_id)
    if pool_net is None:
        report.errors.append(f"DHCP pool {dhcp_pool.name} references unknown VLAN {dhcp_pool.vlan_id}")
    else:
        start_ip = ipaddress.IPv4Address(dhcp_pool.start_ip)
        end_ip = ipaddress.IPv4Address(dhcp_pool.end_ip)
        opt43_ip = ipaddress.IPv4Address(dhcp_pool.option43_wlc_ip)
        pool_gw = ipaddress.IPv4Address(dhcp_pool.gateway_ip)

        report.check(
            int(start_ip) <= int(end_ip),
            f"DHCP pool {dhcp_pool.name} range ordered ({start_ip} - {end_ip})",
            f"DHCP pool {dhcp_pool.name} start IP {start_ip} > end IP {end_ip}",
        )
        report.check(
            pool_gw in valid_gateways.get(dhcp_pool.vlan_id, set()),
            f"DHCP pool default gateway {pool_gw} matches VLAN {dhcp_pool.vlan_id} gateway",
            f"DHCP pool default gateway {pool_gw} invalid for VLAN {dhcp_pool.vlan_id}",
        )
        report.check(
            opt43_ip in static_ips_by_vlan.get(dhcp_pool.vlan_id, {}),
            f"DHCP Option 43 WLC target {opt43_ip} resolves to static VLAN {dhcp_pool.vlan_id} infrastructure",
            f"DHCP Option 43 WLC target {opt43_ip} is not a registered static IP in VLAN {dhcp_pool.vlan_id}",
        )

        pool_reserved_blockers: dict[ipaddress.IPv4Address, str] = dict(
            static_ips_by_vlan.get(dhcp_pool.vlan_id, {})
        )
        seg_meta = vlan_meta[dhcp_pool.vlan_id]
        pool_reserved_blockers[ipaddress.IPv4Address(seg_meta.gateway_ip)] = "Router Gateway"
        pool_reserved_blockers[ipaddress.IPv4Address(seg_meta.hsrp_vip)] = "HSRP VIP"

        pool_clean = True
        lease_count = 0
        for ip_int in range(int(start_ip), int(end_ip) + 1):
            lease_count += 1
            candidate = ipaddress.IPv4Address(ip_int)
            if not _is_usable_host(candidate, pool_net):
                pool_clean = False
                report.errors.append(
                    f"DHCP pool {dhcp_pool.name} contains unusable/broadcast/out-of-subnet IP {candidate} for {pool_net}"
                )
            elif candidate in pool_reserved_blockers:
                pool_clean = False
                report.errors.append(
                    f"DHCP pool {dhcp_pool.name} overlaps reserved IP {candidate} ({pool_reserved_blockers[candidate]})"
                )

        if pool_clean:
            report.passed_checks.append(
                f"DHCP pool {dhcp_pool.name} ({start_ip}-{end_ip}, {lease_count} leases) "
                f"strictly inside {pool_net} with zero static/VIP/broadcast collisions"
            )

        # Ensure all dynamic devices fall inside the DHCP pool
        for dev in devices:
            if dev.vlan_id == dhcp_pool.vlan_id and dev.allocation == "dhcp":
                dev_ip = ipaddress.IPv4Address(dev.ip)
                report.check(
                    int(start_ip) <= int(dev_ip) <= int(end_ip),
                    f"Dynamic lease {dev.hostname} ({dev_ip}) sits inside DHCP pool {start_ip}-{end_ip}",
                    f"Dynamic lease {dev.hostname} ({dev_ip}) falls OUTSIDE DHCP pool {start_ip}-{end_ip}",
                )

    return report


def run_negative_self_tests() -> list[tuple[str, bool, str]]:
    """Prove the validator detects real subnet/collision/DHCP boundary defects."""
    results: list[tuple[str, bool, str]] = []

    # Case 1: Historical WLC .67 collision against IT-PC2 (.67)
    bad_wlc_devices = tuple(
        DeviceAssignment(
            hostname=d.hostname,
            role=d.role,
            vlan_id=d.vlan_id,
            interface=d.interface,
            ip="192.168.30.67" if d.hostname == "AU-WLC-01" else d.ip,
            default_gateway=d.default_gateway,
            allocation=d.allocation,
        )
        for d in AU_DEVICES
    )
    r1 = verify_network_plan(AU_VLANS, AU_TRANSITS, bad_wlc_devices, AU_DHCP_POOL)
    c1_ok = (not r1.ok) and any("Duplicate IP collision: 192.168.30.67" in e for e in r1.errors)
    results.append(
        (
            "Catch WLC .67 vs IT-PC2 duplicate IP collision",
            c1_ok,
            r1.errors[0] if r1.errors else "FAILED TO DETECT",
        )
    )

    # Case 2: Historical 19-host DHCP pool starting at .77 (.77-.95) colliding with VIP .94 & Bcast .95
    bad_pool = DhcpPoolSpec(
        name="LEGACY_OVERRUN_POOL",
        vlan_id=60,
        start_ip="192.168.30.77",
        end_ip="192.168.30.95",
        option43_wlc_ip="192.168.30.71",
        gateway_ip="192.168.30.65",
    )
    r2 = verify_network_plan(AU_VLANS, AU_TRANSITS, AU_DEVICES, bad_pool)
    c2_ok = (
        (not r2.ok)
        and any("192.168.30.94" in e for e in r2.errors)
        and any("192.168.30.95" in e for e in r2.errors)
    )
    results.append(
        (
            "Catch DHCP pool overrun into HSRP VIP .94 & Broadcast .95",
            c2_ok,
            "; ".join(r2.errors[:2]) if r2.errors else "FAILED TO DETECT",
        )
    )

    # Case 3: Overlapping VLSM subnet injection (/26 overlapping /27)
    bad_vlans = (
        VlanSegment(40, "DELIVERY_OVERLAP", "192.168.30.0/26", "Fa0/0.40", "192.168.30.1", "192.168.30.30"),
        AU_VLANS[1],
        AU_VLANS[2],
    )
    r3 = verify_network_plan(bad_vlans, AU_TRANSITS, AU_DEVICES, AU_DHCP_POOL)
    c3_ok = (not r3.ok) and any("Subnet overlap detected" in e for e in r3.errors)
    results.append(
        (
            "Catch VLSM subnet overlap (/26 overlapping /27)",
            c3_ok,
            r3.errors[0] if r3.errors else "FAILED TO DETECT",
        )
    )

    # Case 4: Host assigned to subnet broadcast address (.31)
    bad_bcast_devices = AU_DEVICES + (
        DeviceAssignment(
            hostname="ROGUE-BCAST-HOST",
            role="workstation",
            vlan_id=40,
            interface="AU-SW-01:Fa0/17",
            ip="192.168.30.31",
            default_gateway="192.168.30.1",
            allocation="static",
        ),
    )
    r4 = verify_network_plan(AU_VLANS, AU_TRANSITS, bad_bcast_devices, AU_DHCP_POOL)
    c4_ok = (not r4.ok) and any("broadcast address 192.168.30.31" in e for e in r4.errors)
    results.append(
        (
            "Catch broadcast address (.31) host collision",
            c4_ok,
            r4.errors[0] if r4.errors else "FAILED TO DETECT",
        )
    )

    return results


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Australia Branch VLSM subnets, gateways, HSRP VIPs, DHCP pool, and host IPs."
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON audit report",
    )
    parser.add_argument(
        "--skip-self-test",
        action="store_true",
        help="Skip built-in negative fault-injection self-tests",
    )
    args = parser.parse_args()

    report = verify_network_plan(AU_VLANS, AU_TRANSITS, AU_DEVICES, AU_DHCP_POOL)
    self_tests = [] if args.skip_self_test else run_negative_self_tests()
    self_tests_ok = all(ok for _, ok, _ in self_tests)

    if args.json:
        payload = {
            "branch": "Australia Branch (AU)",
            "plan_ok": report.ok,
            "self_tests_ok": self_tests_ok,
            "vlans": [
                {
                    "vlan_id": v.vlan_id,
                    "name": v.name,
                    "cidr": v.cidr,
                    "gateway": v.gateway_ip,
                    "hsrp_vip": v.hsrp_vip,
                    "broadcast": str(ipaddress.IPv4Network(v.cidr, strict=True).broadcast_address),
                }
                for v in AU_VLANS
            ],
            "device_count": len(AU_DEVICES),
            "passed_checks": len(report.passed_checks),
            "errors": report.errors,
            "negative_self_tests": [
                {"case": name, "passed": ok, "caught": detail}
                for name, ok, detail in self_tests
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0 if (report.ok and self_tests_ok) else 1

    print("=" * 78)
    print(" Enterprise Cisco Australia Branch — VLSM & Addressing Plan Audit")
    print("=" * 78)
    print(f"{'VLAN':<6} {'Department':<16} {'Subnet':<17} {'GW':<14} {'HSRP VIP':<14} {'Bcast':<14}")
    print("-" * 78)
    for v in AU_VLANS:
        net = ipaddress.IPv4Network(v.cidr, strict=True)
        print(
            f"{v.vlan_id:<6} {v.name:<16} {v.cidr:<17} "
            f"{v.gateway_ip:<14} {v.hsrp_vip:<14} {str(net.broadcast_address):<14}"
        )
    print("-" * 78)
    print(
        f"DHCP Pool: {AU_DHCP_POOL.name} | Range: {AU_DHCP_POOL.start_ip} - {AU_DHCP_POOL.end_ip} "
        f"| Option 43 WLC: {AU_DHCP_POOL.option43_wlc_ip}"
    )
    print("=" * 78)
    print()

    for msg in report.passed_checks:
        print(f"[PASS] {msg}")
    for err in report.errors:
        print(f"[FAIL] {err}", file=sys.stderr)

    if self_tests:
        print("\n--- Negative Regression Self-Tests (Fault Injection) ---")
        for name, ok, detail in self_tests:
            tag = "PASS" if ok else "FAIL"
            print(f"[{tag}] {name} -> {detail}")

    print("\n" + "=" * 78)
    print(
        f"Summary: Plan Checks Passed={len(report.passed_checks)} | "
        f"Plan Errors={len(report.errors)} | "
        f"Self-Tests={'PASS' if self_tests_ok else 'FAIL'} ({len(self_tests)}/{len(self_tests)})"
    )
    print("=" * 78)

    return 0 if (report.ok and self_tests_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())
