from dataclasses import dataclass
import base64
import ipaddress
import json
import os
import subprocess


@dataclass(frozen=True)
class DhcpLease:
    scope: str
    ip: str
    hostname: str = ""
    dns_name: str = ""
    dns_servers: tuple[str, ...] = ()
    mac: str = ""
    state: str = "Active"

    @classmethod
    def from_dict(cls, data: dict) -> "DhcpLease":
        raw_dns = data.get("DnsServers") or data.get("dns_servers") or ()
        if isinstance(raw_dns, str):
            raw_dns = (raw_dns,)
        return cls(
            scope=str(data.get("Scope") or ""),
            ip=str(data.get("IP") or ""),
            hostname=str(data.get("Hostname") or ""),
            dns_name=str(data.get("DnsName") or ""),
            dns_servers=tuple(str(s) for s in raw_dns if s),
            mac=str(data.get("MAC") or ""),
            state=str(data.get("State") or "Active"),
        )

    @property
    def ip_obj(self) -> ipaddress.IPv4Address:
        return ipaddress.IPv4Address(self.ip)


# Inputs arrive via environment variables, so the script is constant (no injection,
# no brace escaping) and can be base64-encoded once at import time.
_PS_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch {}

$p = @{}
if ($env:DHCP_COMPUTER) { $p.ComputerName = $env:DHCP_COMPUTER }

$rows = [System.Collections.Generic.List[object]]::new()
$serverDns = $null
$serverDnsLoaded = $false

foreach ($s in Get-DhcpServerv4Scope @p) {
    $scope = $s.ScopeId.IPAddressToString
    if ($scope -notlike '192.168.*') { continue }

    $opt = Get-DhcpServerv4OptionValue @p -ScopeId $s.ScopeId -OptionId 6 -ErrorAction SilentlyContinue
    if (-not $opt) {
        # Server-level option 6 is identical for every scope: fetch it at most once.
        if (-not $serverDnsLoaded) {
            $serverDns = Get-DhcpServerv4OptionValue @p -OptionId 6 -ErrorAction SilentlyContinue
            $serverDnsLoaded = $true
        }
        $opt = $serverDns
    }
    $dns = @()
    if ($opt) { $dns = @($opt.Value) }

    foreach ($l in Get-DhcpServerv4Lease @p -ScopeId $s.ScopeId) {
        $rows.Add([pscustomobject]@{
            Scope      = $scope
            IP         = $l.IPAddress.IPAddressToString
            Hostname   = $l.HostName
            DnsName    = ''
            DnsServers = $dns
            MAC        = $l.ClientId
            State      = [string]$l.AddressState
        })
    }
}

if ($env:DHCP_RESOLVE_PTR -eq '1' -and $rows.Count) {
    # PTR lookups dominate runtime when done serially; run them concurrently.
    $resolve = {
        param($ip)
        try {
            foreach ($r in Resolve-DnsName -Name $ip -Type PTR -QuickTimeout -ErrorAction Stop) {
                if ($r.Type -eq 'PTR' -and $r.NameHost) { return [string]$r.NameHost }
            }
        } catch {}
        ''
    }
    $pool = [runspacefactory]::CreateRunspacePool(1, [Math]::Max(1, [int]$env:DHCP_PTR_THREADS))
    $pool.Open()
    try {
        $jobs = foreach ($row in $rows) {
            $ps = [powershell]::Create().AddScript($resolve).AddArgument($row.IP)
            $ps.RunspacePool = $pool
            [pscustomobject]@{ Row = $row; Ps = $ps; Handle = $ps.BeginInvoke() }
        }
        foreach ($j in $jobs) {
            $j.Row.DnsName = [string](@($j.Ps.EndInvoke($j.Handle))[0])
            $j.Ps.Dispose()
        }
    } finally {
        $pool.Dispose()
    }
}

ConvertTo-Json -InputObject $rows.ToArray() -Compress -Depth 3
"""

_PS_ENCODED = base64.b64encode(_PS_SCRIPT.encode("utf-16-le")).decode("ascii")


def _run_windows_dhcp_json(
    computer_name: str | None = None,
    *,
    resolve_ptr: bool = True,
    ptr_threads: int = 32,
) -> list[dict[str, object]]:
    env = os.environ | {
        "DHCP_COMPUTER": computer_name or "",
        "DHCP_RESOLVE_PTR": "1" if resolve_ptr else "0",
        "DHCP_PTR_THREADS": str(max(1, ptr_threads)),
    }
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", _PS_ENCODED],
        capture_output=True,
        encoding="utf-8-sig",
        errors="replace",
        env=env,
        check=True,
    )
    out = proc.stdout.strip()
    if not out:
        return []

    raw = json.loads(out)
    return [raw] if isinstance(raw, dict) else raw


def post_init(
    computer_name: str | None = None,
    *,
    resolve_ptr: bool = True,
    ptr_threads: int = 32,
) -> list[dict[str, object]]:
    return _run_windows_dhcp_json(
        computer_name,
        resolve_ptr=resolve_ptr,
        ptr_threads=ptr_threads,
    )


def get_windows_dhcp(
    computer_name: str | None = None,
    *,
    resolve_ptr: bool = True,
    ptr_threads: int = 32,
) -> list[DhcpLease]:
    records = _run_windows_dhcp_json(
        computer_name,
        resolve_ptr=resolve_ptr,
        ptr_threads=ptr_threads,
    )
    return [DhcpLease.from_dict(record) for record in records]
