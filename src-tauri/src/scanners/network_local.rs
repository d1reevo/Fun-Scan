//! Optional Minecraft-only report data. The GUI obtains consent for each scan;
//! headless scans never request it. Diagnostics do not participate in the verdict.
use crate::models::{ScannerProcessEntry, ScannerProcessNetwork};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

fn minecraft_client(p: &ScannerProcessEntry) -> bool {
    if !matches!(
        p.name.to_ascii_lowercase().as_str(),
        "java.exe" | "javaw.exe"
    ) || p.pid == 0
    {
        return false;
    }
    let cmd = p.command_line.as_deref().unwrap_or("").to_ascii_lowercase();
    cmd.split_ascii_whitespace().any(|t| {
        matches!(
            t.trim_matches('"'),
            "net.minecraft.client.main.main"
                | "net.fabricmc.loader.impl.launch.knot.knotclient"
                | "net.fabricmc.loader.launch.knot.knotclient"
                | "org.quiltmc.loader.impl.launch.knot.knotclient"
                | "forgeclient"
                | "neoforgeclient"
                | "minecraftclient"
        )
    }) || (cmd.contains("--gamedir ")
        && cmd.contains("--assetsdir ")
        && cmd.contains("--assetindex "))
}

fn loopback(ip: IpAddr) -> bool {
    ip.is_loopback()
        || matches!(ip,IpAddr::V6(v) if v.to_ipv4_mapped().is_some_and(|a|a.is_loopback()))
}
fn recognized_tunnel(active: bool, description: &str) -> bool {
    if !active {
        return false;
    }
    let text = description.to_ascii_lowercase();
    [
        "wireguard",
        "wintun",
        "openvpn",
        "tap-windows",
        "tailscale",
        "nordlynx",
        "fortinet ssl vpn",
        "anyconnect",
        "tunnelbear",
        "protonvpn",
    ]
    .iter()
    .any(|tag| text.contains(tag))
        || text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| matches!(word, "vpn" | "tun"))
}
fn summarize(
    pid: u32,
    minecraft_clients: u32,
    rows: &[(u32, SocketAddr)],
    complete: bool,
    vpn_active: Option<bool>,
) -> ScannerProcessNetwork {
    let mut local = false;
    let mut remote = None;
    for &(owner, addr) in rows {
        if owner != pid || addr.port() == 0 {
            continue;
        }
        let ip = addr.ip().to_canonical();
        if loopback(ip) {
            local = true;
        } else if !ip.is_unspecified() && !ip.is_multicast() {
            // Prefer the usual game port over other TCP traffic from the same
            // process. Neither the port nor the address establishes a proxy.
            let rank = match addr.port() {
                25565 => 0,
                80 | 443 => 2,
                _ => 1,
            };
            remote = Some(remote.map_or((rank, ip, addr.port()), |prev| {
                std::cmp::min(prev, (rank, ip, addr.port()))
            }));
        }
    }
    ScannerProcessNetwork {
        remote_ip: remote.map(|(_, ip, _)| ip),
        port: remote.map(|(_, _, port)| port),
        loopback: (complete || local).then_some(local),
        minecraft_clients,
        vpn_active,
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::Win32::Foundation::ERROR_INSUFFICIENT_BUFFER;
    use windows::Win32::NetworkManagement::IpHelper::*;
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;

    fn tcp_snapshot(af: u32, pids: &[u32], result: &mut Vec<(u32, SocketAddr)>) -> Option<()> {
        let mut required = 0u32;
        for _ in 0..3 {
            if required > 8 * 1024 * 1024 {
                return None;
            }
            // All DWORD fields in MIB_TCP[6]ROW_OWNER_PID have alignment 4.
            let mut buf = vec![0u32; (required as usize).div_ceil(4)];
            let output = if buf.is_empty() {
                None
            } else {
                Some(buf.as_mut_ptr().cast())
            };
            let status = unsafe {
                GetExtendedTcpTable(
                    output,
                    &mut required,
                    false,
                    af,
                    TCP_TABLE_OWNER_PID_CONNECTIONS,
                    0,
                )
            };
            if status == ERROR_INSUFFICIENT_BUFFER.0 {
                continue;
            }
            if status != 0 {
                return None;
            }
            let count = *buf.first()? as usize;
            let row_bytes = if af == 2 {
                std::mem::size_of::<MIB_TCPROW_OWNER_PID>()
            } else {
                std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>()
            };
            if count > (buf.len().saturating_sub(1) * 4) / row_bytes {
                return None;
            }
            for i in 0..count {
                let offset = 1 + i * row_bytes / 4;
                let (pid, state, ip, port) = if af == 2 {
                    // GetExtendedTcpTable succeeded, row size and count validated above.
                    let row = unsafe {
                        buf.as_ptr()
                            .add(offset)
                            .cast::<MIB_TCPROW_OWNER_PID>()
                            .read_unaligned()
                    };
                    (
                        row.dwOwningPid,
                        row.dwState,
                        IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
                        row.dwRemotePort,
                    )
                } else {
                    let row = unsafe {
                        buf.as_ptr()
                            .add(offset)
                            .cast::<MIB_TCP6ROW_OWNER_PID>()
                            .read_unaligned()
                    };
                    (
                        row.dwOwningPid,
                        row.dwState,
                        IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                        row.dwRemotePort,
                    )
                };
                if state == MIB_TCP_STATE_ESTAB.0 as u32 && pids.contains(&pid) {
                    result.push((pid, SocketAddr::new(ip, u16::from_be(port as u16))));
                }
            }
            return Some(());
        }
        None
    }
    fn tunnel() -> Option<bool> {
        let mut ptr = std::ptr::null_mut();
        if unsafe { GetIfTable2(&mut ptr) }.0 != 0 || ptr.is_null() {
            return None;
        }
        // The OS owns a variable-length array until FreeMibTable. No adapter
        // addresses, identifiers or host names are retained.
        let result = unsafe {
            let count = (*ptr).NumEntries as usize;
            let base = std::ptr::addr_of!((*ptr).Table).cast::<MIB_IF_ROW2>();
            let found = (0..count).any(|i| {
                let row = &*base.add(i);
                let len = row
                    .Description
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(row.Description.len());
                recognized_tunnel(
                    row.OperStatus == IfOperStatusUp,
                    &String::from_utf16_lossy(&row.Description[..len]),
                )
            });
            FreeMibTable(ptr.cast());
            found
        };
        Some(result)
    }
    pub(super) fn attach(processes: &mut [ScannerProcessEntry], pids: &[u32]) {
        let mut rows = Vec::new();
        let v4 = tcp_snapshot(2, pids, &mut rows).is_some();
        let v6 = tcp_snapshot(23, pids, &mut rows).is_some();
        let vpn_active = tunnel();
        for process in processes.iter_mut().filter(|p| minecraft_client(p)) {
            process.network = Some(summarize(
                process.pid, pids.len() as u32, &rows, v4 && v6, vpn_active,
            ));
        }
    }
}

#[cfg(windows)]
pub(super) fn attach_summary(processes: &mut [ScannerProcessEntry]) {
    let mut pids: Vec<_> = processes
        .iter()
        .filter(|p| minecraft_client(p))
        .map(|p| p.pid)
        .collect();
    pids.sort_unstable();
    pids.dedup();
    if !pids.is_empty() {
        win::attach(processes, &pids);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostics_exclude_other_java_apps() {
        let mut p = ScannerProcessEntry {
            pid: 12,
            name: "javaw.exe".into(),
            command_line: Some("javaw -jar other.jar".into()),
            ..Default::default()
        };
        assert!(!minecraft_client(&p));
        p.command_line = Some("javaw net.minecraft.client.main.Main".into());
        assert!(minecraft_client(&p));
        p.name = "launcher.exe".into();
        assert!(!minecraft_client(&p));
        assert!(!recognized_tunnel(false, "WireGuard Tunnel"));
        assert!(!recognized_tunnel(true, "Hyper-V Ethernet"));
        assert!(recognized_tunnel(true, "Wintun Userspace Tunnel"));
    }
    #[test]
    fn optional_summary_keeps_one_remote_and_no_local_or_other_process_address() {
        let rows = [
            (7, "[::1]:25565".parse().unwrap()),
            (7, "127.4.0.3:123".parse().unwrap()),
            (7, "[::ffff:127.0.0.1]:9000".parse().unwrap()),
            (7, "192.0.2.11:443".parse().unwrap()),
            (7, "192.0.2.10:25565".parse().unwrap()),
            (10, "203.0.113.5:25565".parse().unwrap()),
        ];
        for row in &rows[..3] {
            let local = summarize(7, 2, &[*row], true, None);
            assert_eq!(local.loopback, Some(true));
            assert!(local.remote_ip.is_none() && local.port.is_none());
        }
        let summary = summarize(7, 2, &rows, true, Some(true));
        assert_eq!(serde_json::to_value(summary).unwrap(), serde_json::json!({
            "loopback": true, "minecraftClients": 2, "vpnActive": true,
            "remoteIp": "192.0.2.10", "port": 25565
        }));
        assert_eq!(summarize(9, 2, &rows, false, None).loopback, None);
        assert_eq!(summarize(9, 2, &rows, true, None).loopback, Some(false));
        let mut client = ScannerProcessEntry {
            pid: 7,
            name: "java.exe".into(),
            command_line: Some("java net.minecraft.client.main.Main".into()),
            ..Default::default()
        };
        super::super::processes::attach_network_summary(std::slice::from_mut(&mut client), false);
        assert!(serde_json::to_value(&client).unwrap().get("network").is_none());
    }
}
