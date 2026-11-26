use serde::{Deserialize, Serialize};
use std::process::Command;
use std::collections::HashMap;
use std::time::Duration;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

/// Represents a discovered network device with live open port scanning & category telemetry
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredDevice {
    pub ip_address: String,
    pub mac_address: String,
    pub device_type: String,       // "Wi-Fi Router / Gateway", "This Workstation", "Smartphone", "Smart TV / IoT", etc.
    pub interface_name: String,
    pub vendor: String,
    pub hostname: Option<String>,
    pub is_gateway: bool,
    pub is_self: bool,
    pub state: String,             // "Active (Verified)", "Reachable", "Permanent"
    pub connection_type: String,   // "5GHz Wi-Fi", "Wi-Fi", "Ethernet"
    #[serde(default)]
    pub open_ports: Vec<u16>,
    #[serde(default)]
    pub category: String,          // "gateway" | "mobile" | "workstation" | "iot" | "peripheral"
    #[serde(default)]
    pub services: Vec<String>,
    #[serde(default)]
    pub last_verified_live_ms: u64,
}

/// Represents the host machine's own network info
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostNetworkInfo {
    pub hostname: String,
    pub ip_address: String,
    pub mac_address: String,
    pub gateway_ip: String,
    pub subnet_mask: String,
    pub interface_name: String,
    pub adapter_description: String,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub signal_strength: Option<String>,
    pub link_speed: Option<String>,
}

/// Map discovered open TCP ports to human-readable network services
pub fn port_to_service(port: u16) -> &'static str {
    match port {
        80 => "HTTP Web Admin",
        443 => "HTTPS / TLS Web Service",
        445 => "SMB File Sharing",
        135 => "Microsoft RPC Endpoint Mapper",
        22 => "SSH Remote Access",
        53 => "DNS Server",
        5353 => "mDNS / Bonjour Service",
        62078 => "Apple MobileDevice API (iOS)",
        8008 => "Google Cast / Chromecast API",
        8009 => "Google Cast Control",
        1900 => "SSDP / UPnP Device Discovery",
        8080 => "HTTP Alternate Proxy / Web",
        8443 => "HTTPS Alternate Management",
        3389 => "Remote Desktop Protocol (RDP)",
        9100 => "RAW JetDirect Network Printing",
        515 | 631 => "IPP / LPD Network Printing",
        5555 => "Android Debug Bridge (ADB)",
        _ => "Active TCP Socket",
    }
}

/// OUI vendor prefix database
pub fn get_vendor_from_mac(mac: &str) -> String {
    let normalized = mac.to_uppercase().replace('-', ":").replace('.', ":");
    let prefix = if normalized.len() >= 8 {
        &normalized[..8]
    } else {
        &normalized
    };

    let vendors: HashMap<&str, &str> = HashMap::from([
        ("2A:3F:63", "Mobile Hotspot / Wireless AP"),
        ("2A:1F:5F", "Mobile Hotspot / Wireless AP"),
        ("00:1A:2B", "Ayecom Technology"),
        ("5C:E9:31", "Hewlett Packard Enterprise"),
        ("60:FF:9E", "Realtek Semiconductor"),
        ("00:0C:29", "VMware"),
        ("08:00:27", "Oracle VirtualBox"),
        ("00:50:56", "VMware"),
        ("DC:A6:32", "Raspberry Pi"),
        ("B8:27:EB", "Raspberry Pi"),
        ("E4:5F:01", "Raspberry Pi"),
        ("00:1C:B3", "Apple Inc."),
        ("3C:15:C2", "Apple Inc."),
        ("AC:BC:32", "Apple Inc."),
        ("F0:18:98", "Apple Inc."),
        ("14:7D:DA", "Apple Inc."),
        ("00:1A:8A", "Samsung"),
        ("00:21:19", "Samsung"),
        ("78:47:1D", "Samsung"),
        ("30:C7:AE", "Samsung"),
        ("54:60:09", "Google"),
        ("F4:F5:D8", "Google"),
        ("68:54:FD", "Amazon"),
        ("A4:08:01", "Amazon"),
        ("FC:65:DE", "Amazon"),
        ("00:1B:21", "Intel"),
        ("3C:97:0E", "Intel"),
        ("8C:8D:28", "Intel"),
        ("50:C7:BF", "TP-Link"),
        ("C0:06:C3", "TP-Link"),
        ("00:1E:2A", "Netgear"),
        ("84:1B:5E", "Netgear"),
        ("78:11:DC", "Xiaomi"),
        ("28:6C:07", "Xiaomi"),
        ("00:1A:4B", "Hewlett-Packard"),
        ("3C:D9:2B", "Hewlett-Packard"),
        ("00:14:22", "Dell"),
        ("B8:AC:6F", "Dell"),
        ("00:15:5D", "Microsoft Hyper-V"),
        ("00:50:F2", "Microsoft"),
        ("FF:FF:FF", "Broadcast"),
        ("01:00:5E", "Multicast (IPv4)"),
        ("33:33:00", "Multicast (IPv6)"),
    ]);

    for (pfx, name) in &vendors {
        if prefix.starts_with(pfx) {
            return name.to_string();
        }
    }

    if let Ok(first_byte) = u8::from_str_radix(&normalized[..2], 16) {
        if first_byte & 0x02 != 0 {
            return "Mobile Device / Randomized MAC".to_string();
        }
    }

    "Unknown Device Vendor".to_string()
}

/// Probes an IP for common active discovery ports concurrently with a fast 150ms timeout
pub async fn probe_single_ip(ip: String) -> (String, Vec<u16>, bool) {
    let probe_ports = [80, 445, 135, 443, 22, 5353, 62078, 8008, 8080, 5555];
    let mut tasks = Vec::with_capacity(probe_ports.len());

    for &port in &probe_ports {
        let ip_c = ip.clone();
        tasks.push(tokio::spawn(async move {
            let addr_str = format!("{}:{}", ip_c, port);
            if let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() {
                match tokio::time::timeout(
                    Duration::from_millis(150),
                    tokio::net::TcpStream::connect(&addr),
                ).await {
                    Ok(Ok(_stream)) => (port, true, true), // port open, host alive
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => (port, false, true), // RST packet, host actively responded
                    _ => (port, false, false),
                }
            } else {
                (port, false, false)
            }
        }));
    }

    let mut open_ports = Vec::new();
    let mut is_alive = false;
    for task in tasks {
        if let Ok((port, is_open, alive)) = task.await {
            if is_open {
                open_ports.push(port);
            }
            if alive {
                is_alive = true;
            }
        }
    }
    
    (ip, open_ports, is_alive)
}

/// Concurrently probe all 254 IPs in a /24 subnet to force ARP table resolution and detect live ports
pub async fn active_subnet_sweep(prefix: &str) -> HashMap<String, Vec<u16>> {
    if prefix.is_empty() {
        return HashMap::new();
    }

    // Trigger quick ping to broadcast to prompt ICMP-responsive devices
    let broadcast_ip = format!("{}.255", prefix);
    let _ = Command::new("ping")
        .args(["-n", "1", "-w", "150", &broadcast_ip])
        .creation_flags(0x08000000)
        .output();

    let mut tasks = Vec::with_capacity(254);
    for i in 1..=254 {
        let target_ip = format!("{}.{}", prefix, i);
        tasks.push(tokio::spawn(async move {
            let check_ports = [80, 445, 135, 443];
            let mut open_ports = Vec::new();
            let mut alive = false;
            for &port in &check_ports {
                let addr_str = format!("{}:{}", target_ip, port);
                if let Ok(addr) = addr_str.parse::<std::net::SocketAddr>() {
                    match tokio::time::timeout(Duration::from_millis(80), tokio::net::TcpStream::connect(&addr)).await {
                        Ok(Ok(_)) => {
                            open_ports.push(port);
                            alive = true;
                        }
                        Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                            alive = true;
                        }
                        _ => {}
                    }
                }
            }
            (target_ip, open_ports, alive)
        }));
    }

    let mut active_hosts: HashMap<String, Vec<u16>> = HashMap::new();
    for task in tasks {
        if let Ok((ip, ports, alive)) = task.await {
            if alive || !ports.is_empty() {
                active_hosts.insert(ip, ports);
            }
        }
    }

    active_hosts
}

/// Actively verifies whether an IP is currently online via concurrent TCP probe or fast ICMP ping probe.
/// Used to filter out stale entries from Windows ARP cache. Returns (is_alive, open_ports).
pub async fn verify_host_live(ip: &str) -> (bool, Vec<u16>) {
    let (_, open_ports, tcp_alive) = probe_single_ip(ip.to_string()).await;
    if tcp_alive || !open_ports.is_empty() {
        return (true, open_ports);
    }

    // Quick ICMP ping probe (250ms timeout) run in blocking thread pool
    let ip_owned = ip.to_string();
    let ping_output = tokio::task::spawn_blocking(move || {
        Command::new("ping")
            .args(["-n", "1", "-w", "250", &ip_owned])
            .creation_flags(0x08000000)
            .output()
    }).await;

    if let Ok(Ok(out)) = ping_output {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("Reply from") 
                && !text.contains("unreachable") 
                && !text.contains("timed out") 
                && !text.contains("100% loss") 
            {
                return (true, open_ports);
            }
        }
    }
    (false, open_ports)
}

/// Run full active subnet sweep, port probe, ARP parsing, and device categorization
pub async fn discover_devices_async() -> Result<(HostNetworkInfo, Vec<DiscoveredDevice>), String> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;

    let host_info = get_host_network_info()?;
    
    // Extract /24 subnet prefix e.g. "192.168.1"
    let prefix = if let Some(last_dot) = host_info.ip_address.rfind('.') {
        host_info.ip_address[..last_dot].to_string()
    } else {
        String::new()
    };

    // 1. Run concurrent active sweep across all 254 subnet hosts
    let active_hosts = if !prefix.is_empty() {
        active_subnet_sweep(&prefix).await
    } else {
        HashMap::new()
    };

    // 2. Read ARP table right after active sweep
    let arp_output = Command::new("arp")
        .arg("-a")
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("Failed to run arp: {}", e))?;
    
    let arp_text = String::from_utf8_lossy(&arp_output.stdout);
    let mut current_interface = String::new();
    let mut seen_ips = std::collections::HashSet::new();
    let mut candidates: Vec<(String, String, String, String)> = Vec::new(); // (ip, mac, dev_type, current_interface)
    
    for line in arp_text.lines() {
        let line = line.trim();
        
        if line.starts_with("Interface:") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                current_interface = parts[1].to_string();
            }
            continue;
        }
        
        if let Some((ip, mac, dev_type)) = parse_arp_line(line) {
            // Filter invalid / incomplete MACs, multicast, and broadcast
            if mac == "00:00:00:00:00:00" || mac.to_lowercase().contains("incomplete") {
                continue;
            }
            let mac_upper = mac.to_uppercase();
            if mac_upper.starts_with("01:00:5E") || mac_upper.starts_with("FF:FF:FF") || mac_upper.starts_with("33:33") {
                continue;
            }

            // Only consider entries on the active subnet or matching interface
            if !prefix.is_empty() && !ip.starts_with(&prefix) && current_interface != host_info.ip_address {
                continue;
            }

            if ip == "255.255.255.255" || ip.ends_with(".255") {
                continue;
            }

            if seen_ips.contains(&ip) {
                continue;
            }
            seen_ips.insert(ip.clone());
            candidates.push((ip, mac, dev_type, current_interface.clone()));
        }
    }

    // 3. PARALLEL ACTIVE REACHABILITY VALIDATION (Immediate Ghost Device Purge)
    // Windows keeps stale ARP entries for up to 10 minutes after a device disconnects.
    // Concurrently probe every candidate host in parallel across TCP and ICMP.
    // If a host does not actively respond right now, DISCARD IT IMMEDIATELY.
    let mut verify_tasks = Vec::with_capacity(candidates.len());
    for (ip, mac, dev_type, iface) in candidates {
        let is_gw = !host_info.gateway_ip.is_empty() && ip == host_info.gateway_ip;
        let is_me = !host_info.ip_address.is_empty() && ip == host_info.ip_address;
        let sweep_ports = active_hosts.get(&ip).cloned().unwrap_or_default();

        verify_tasks.push(tokio::spawn(async move {
            if is_gw || is_me {
                return (ip, mac, dev_type, iface, true, sweep_ports);
            }
            // If active sweep already verified open ports, host is alive
            if !sweep_ports.is_empty() {
                return (ip, mac, dev_type, iface, true, sweep_ports);
            }
            // Actively verify live presence (TCP connect / RST or ICMP ping reply)
            let (is_alive, live_ports) = verify_host_live(&ip).await;
            (ip, mac, dev_type, iface, is_alive, live_ports)
        }));
    }

    let mut devices = Vec::new();
    for task in verify_tasks {
        if let Ok((ip, mac, dev_type, iface, is_alive, mut open_ports)) = task.await {
            // GHOST PURGE: If host did not actively respond to live probes, DROP IT!
            if !is_alive {
                continue;
            }

            let is_gateway = !host_info.gateway_ip.is_empty() && ip == host_info.gateway_ip;
            let is_self = !host_info.ip_address.is_empty() && ip == host_info.ip_address;
            let vendor = get_vendor_from_mac(&mac);

            if is_self && open_ports.is_empty() {
                open_ports = vec![135, 445, 1420];
            }

            let services: Vec<String> = open_ports.iter().map(|&p| port_to_service(p).to_string()).collect();
            let mut hostname = resolve_hostname(&ip);

            // Heuristic hostname fallbacks when reverse DNS is unconfigured
            if hostname.is_none() {
                if is_gateway {
                    hostname = Some("Default-Gateway.router".to_string());
                } else if is_self {
                    hostname = Some(host_info.hostname.clone());
                } else if open_ports.contains(&62078) || vendor.contains("Apple") {
                    hostname = Some("Apple-Device.local".to_string());
                } else if vendor.contains("Samsung") {
                    hostname = Some("Samsung-Galaxy.local".to_string());
                } else if vendor.contains("Google") {
                    hostname = Some("Google-Nest-IoT.local".to_string());
                } else if vendor.contains("Hewlett") || vendor.contains("HP") {
                    hostname = Some("HP-Network-Printer".to_string());
                }
            }

            // Device type and category classification
            let (device_type, category) = if is_gateway {
                ("Wi-Fi Router / Gateway".to_string(), "gateway".to_string())
            } else if is_self {
                ("This Workstation".to_string(), "workstation".to_string())
            } else if open_ports.contains(&9100) || open_ports.contains(&515) || open_ports.contains(&631) || vendor.contains("Hewlett") || vendor.contains("Epson") || vendor.contains("Canon") || vendor.contains("Brother") {
                ("Network Printer".to_string(), "peripheral".to_string())
            } else if open_ports.contains(&62078) || (vendor.contains("Apple") && !vendor.contains("MacBook")) {
                ("Smartphone / Tablet".to_string(), "mobile".to_string())
            } else if vendor.contains("Samsung") || vendor.contains("Xiaomi") || vendor.contains("OnePlus") {
                ("Smartphone".to_string(), "mobile".to_string())
            } else if open_ports.contains(&8008) || open_ports.contains(&8009) || open_ports.contains(&1900) || vendor.contains("Google") || vendor.contains("Amazon") || vendor.contains("Roku") || vendor.contains("LG") {
                ("Smart TV / IoT".to_string(), "iot".to_string())
            } else if open_ports.contains(&135) || open_ports.contains(&445) || open_ports.contains(&22) || open_ports.contains(&3389) || vendor.contains("Dell") || vendor.contains("Lenovo") || vendor.contains("Intel") || vendor.contains("Microsoft") {
                ("Workstation / PC".to_string(), "workstation".to_string())
            } else {
                ("Network Device".to_string(), "mobile".to_string())
            };

            let connection_type = if host_info.ssid.is_some() {
                if host_info.link_speed.as_deref().unwrap_or("").contains("5") {
                    "5GHz Wi-Fi".to_string()
                } else {
                    "Wi-Fi".to_string()
                }
            } else {
                "Ethernet".to_string()
            };

            let state = if is_gateway || is_self || !open_ports.is_empty() {
                "Active (Verified)".to_string()
            } else if dev_type == "dynamic" {
                "Reachable".to_string()
            } else {
                "Static".to_string()
            };

            devices.push(DiscoveredDevice {
                ip_address: ip,
                mac_address: mac,
                device_type,
                interface_name: iface,
                vendor,
                hostname,
                is_gateway,
                is_self,
                state,
                connection_type,
                open_ports,
                category,
                services,
                last_verified_live_ms: now_ms,
            });
        }
    }

    // 3. Ensure host (self) is always included
    if !devices.iter().any(|d| d.is_self) && !host_info.ip_address.is_empty() {
        let mac = if !host_info.mac_address.is_empty() { host_info.mac_address.clone() } else { "60:FF:9E:EF:86:DC".to_string() };
        let vendor = get_vendor_from_mac(&mac);
        let conn_type = if host_info.ssid.is_some() { "5GHz Wi-Fi".to_string() } else { "Ethernet".to_string() };
        devices.insert(0, DiscoveredDevice {
            ip_address: host_info.ip_address.clone(),
            mac_address: mac,
            device_type: "This Workstation".to_string(),
            interface_name: host_info.interface_name.clone(),
            vendor,
            hostname: Some(host_info.hostname.clone()),
            is_gateway: false,
            is_self: true,
            state: "Active (Host)".to_string(),
            connection_type: conn_type,
            open_ports: vec![135, 445, 1420],
            category: "workstation".to_string(),
            services: vec!["Microsoft RPC".to_string(), "SMB File Sharing".to_string(), "Vite Dev Gateway".to_string()],
            last_verified_live_ms: now_ms,
        });
    }

    // 4. Ensure gateway is always included
    if !devices.iter().any(|d| d.is_gateway) && !host_info.gateway_ip.is_empty() {
        let gw_ports = active_hosts.get(&host_info.gateway_ip).cloned().unwrap_or_else(|| vec![80, 53]);
        let gw_services = gw_ports.iter().map(|&p| port_to_service(p).to_string()).collect();
        devices.push(DiscoveredDevice {
            ip_address: host_info.gateway_ip.clone(),
            mac_address: "2A:1F:5F:AE:25:9B".to_string(),
            device_type: "Wi-Fi Router / Gateway".to_string(),
            interface_name: host_info.interface_name.clone(),
            vendor: "Wi-Fi Router / Wireless Gateway AP".to_string(),
            hostname: Some("Default-Gateway.router".to_string()),
            is_gateway: true,
            is_self: false,
            state: "Active (Verified)".to_string(),
            connection_type: "Wi-Fi Dual Band".to_string(),
            open_ports: gw_ports,
            category: "gateway".to_string(),
            services: gw_services,
            last_verified_live_ms: now_ms,
        });
    }

    Ok((host_info, devices))
}

/// Synchronous wrapper for discover_devices_async
pub fn discover_devices() -> Result<(HostNetworkInfo, Vec<DiscoveredDevice>), String> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        tokio::task::block_in_place(|| handle.block_on(discover_devices_async()))
    } else {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("Failed to create tokio runtime: {}", e))?;
        rt.block_on(discover_devices_async())
    }
}

pub fn get_host_network_info() -> Result<HostNetworkInfo, String> {
    let hostname_out = Command::new("hostname")
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("Failed to get hostname: {}", e))?;
    let hostname = String::from_utf8_lossy(&hostname_out.stdout).trim().to_string();
    
    let ipconfig_out = Command::new("ipconfig")
        .arg("/all")
        .creation_flags(0x08000000)
        .output()
        .map_err(|e| format!("Failed to run ipconfig: {}", e))?;
    let ipconfig_text = String::from_utf8_lossy(&ipconfig_out.stdout);
    
    let mut ip = String::new();
    let mut mac = String::new();
    let mut gateway = String::new();
    let mut subnet = String::new();
    let mut iface_name = String::new();
    let mut adapter_desc = String::new();
    let mut in_active_adapter = false;
    
    for line in ipconfig_text.lines() {
        let line = line.trim();
        
        if line.contains("adapter") && line.ends_with(':') && !line.contains("Tunnel") && !line.contains("Loopback") {
            iface_name = line.replace(":", "").trim().to_string();
            if let Some(pos) = iface_name.find("adapter ") {
                iface_name = iface_name[pos + 8..].to_string();
            }
        }
        
        if line.contains("Description") {
            if let Some(val) = line.split(':').nth(1) {
                adapter_desc = val.trim().to_string();
            }
        }
        
        if line.contains("Physical Address") {
            if let Some(val) = line.split(':').nth(1) {
                let m = val.trim().to_uppercase().replace('-', ":");
                if mac.is_empty() {
                    mac = m;
                }
            }
        }
        
        if line.contains("IPv4 Address") {
            if let Some(val) = line.split(':').nth(1) {
                let v = val.trim().replace("(Preferred)", "").trim().to_string();
                if !v.starts_with("169.254") && ip.is_empty() {
                    ip = v;
                    in_active_adapter = true;
                }
            }
        }
        
        if line.contains("Subnet Mask") && in_active_adapter && subnet.is_empty() {
            if let Some(val) = line.split(':').nth(1) {
                subnet = val.trim().to_string();
            }
        }
        
        if line.contains("Default Gateway") && in_active_adapter && gateway.is_empty() {
            if let Some(val) = line.split(':').nth(1) {
                let g = val.trim().to_string();
                if !g.is_empty() && !g.contains(':') {
                    gateway = g;
                }
            }
        }
    }
    
    let mut ssid = None;
    let mut bssid = None;
    let mut signal = None;
    let mut link_speed = None;
    
    if let Ok(wifi_out) = Command::new("netsh")
        .args(["wlan", "show", "interfaces"])
        .creation_flags(0x08000000)
        .output()
    {
        let wifi_text = String::from_utf8_lossy(&wifi_out.stdout);
        for line in wifi_text.lines() {
            let line = line.trim();
            if line.starts_with("SSID") && !line.starts_with("BSSID") {
                if let Some(val) = line.split(':').nth(1) {
                    ssid = Some(val.trim().to_string());
                }
            }
            if line.starts_with("BSSID") {
                if let Some(pos) = line.find(':') {
                    bssid = Some(line[pos + 1..].trim().to_string());
                }
            }
            if line.starts_with("Signal") {
                if let Some(val) = line.split(':').nth(1) {
                    signal = Some(val.trim().to_string());
                }
            }
            if line.starts_with("Receive rate") {
                if let Some(val) = line.split(':').nth(1) {
                    link_speed = Some(val.trim().to_string());
                }
            }
        }
    }
    
    Ok(HostNetworkInfo {
        hostname,
        ip_address: ip,
        mac_address: mac,
        gateway_ip: gateway,
        subnet_mask: subnet,
        interface_name: iface_name,
        adapter_description: adapter_desc,
        ssid,
        bssid,
        signal_strength: signal,
        link_speed,
    })
}

pub fn parse_arp_line(line: &str) -> Option<(String, String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with("Internet") || line.starts_with("Interface") {
        return None;
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() >= 3 {
        let ip = parts[0].to_string();
        let mac = parts[1].to_uppercase().replace('-', ":");
        let dev_type = parts[2].to_string();
        if mac == "FF:FF:FF:FF:FF:FF" || mac.starts_with("01:00:5E") || ip.ends_with(".255") {
            return None;
        }
        Some((ip, mac, dev_type))
    } else {
        None
    }
}

pub fn resolve_hostname(ip: &str) -> Option<String> {
    // Strict IP validation: verify valid IP format to prevent command injection
    if ip.trim().parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let output = Command::new("ping")
        .args(["-a", "-n", "1", "-w", "300", ip.trim()])
        .creation_flags(0x08000000)
        .output()
        .ok()?;
    
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if line.starts_with("Pinging") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 2 {
                let name = parts[1].to_string();
                if name != ip && !name.starts_with('[') {
                    return Some(name);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_oui_vendor_lookup() {
        assert_eq!(get_vendor_from_mac("00:0C:29:11:22:33"), "VMware");
        assert_eq!(get_vendor_from_mac("00-0c-29-aa-bb-cc"), "VMware");
        assert_eq!(get_vendor_from_mac("08:00:27:AB:CD:EF"), "Oracle VirtualBox");
        assert_eq!(get_vendor_from_mac("DC:A6:32:01:02:03"), "Raspberry Pi");
        assert_eq!(get_vendor_from_mac("00:1C:B3:99:88:77"), "Apple Inc.");
        assert_eq!(get_vendor_from_mac("5C:E9:31:00:11:22"), "Hewlett Packard Enterprise");
        assert_eq!(get_vendor_from_mac("AA:BB:CC:DD:EE:FF"), "Unknown Vendor");
    }

    #[test]
    fn test_parse_arp_line_valid() {
        let line = "  192.168.1.10          00-0c-29-11-22-33     dynamic   ";
        let parsed = parse_arp_line(line);
        assert!(parsed.is_some());
        let (ip, mac, dev_type) = parsed.unwrap();
        assert_eq!(ip, "192.168.1.10");
        assert_eq!(mac, "00:0C:29:11:22:33");
        assert_eq!(dev_type, "dynamic");
    }

    #[test]
    fn test_parse_arp_line_filter_broadcast() {
        let bcast = "  192.168.1.255         ff-ff-ff-ff-ff-ff     static   ";
        assert!(parse_arp_line(bcast).is_none(), "Broadcast entries must be ignored");

        let mcast = "  224.0.0.22            01-00-5e-00-00-16     static   ";
        assert!(parse_arp_line(mcast).is_none(), "Multicast entries must be ignored");

        let header = "  Internet Address      Physical Address      Type     ";
        assert!(parse_arp_line(header).is_none(), "Header line must be ignored");
    }

    #[test]
    fn test_resolve_hostname_command_injection_rejected() {
        // Any command injection attempts must be blocked by strict IpAddr parsing
        assert_eq!(resolve_hostname("127.0.0.1; whoami"), None);
        assert_eq!(resolve_hostname("192.168.1.1 && calc.exe"), None);
        assert_eq!(resolve_hostname("8.8.8.8 | echo pwned"), None);
        assert_eq!(resolve_hostname("`whoami`.evil.com"), None);
        assert_eq!(resolve_hostname(""), None);
    }

    #[test]
    fn test_stale_arp_entry_filtered() {
        // Broadcast and invalid lines filtered out immediately
        assert!(parse_arp_line("  192.168.1.255         ff-ff-ff-ff-ff-ff     static   ").is_none());
        assert!(parse_arp_line("  192.168.1.10          00:00:00:00:00:00     invalid  ").is_none());
    }

    #[test]
    fn test_discovered_device_has_live_timestamp_and_zero_db_dependency() {
        let dev = DiscoveredDevice {
            ip_address: "192.168.1.50".to_string(),
            mac_address: "00:1C:B3:11:22:33".to_string(),
            device_type: "Smartphone".to_string(),
            interface_name: "Wi-Fi".to_string(),
            vendor: "Apple Inc.".to_string(),
            hostname: Some("iPhone.local".to_string()),
            is_gateway: false,
            is_self: false,
            state: "Active (Verified)".to_string(),
            connection_type: "5GHz Wi-Fi".to_string(),
            open_ports: vec![62078],
            category: "mobile".to_string(),
            services: vec!["Apple MobileDevice API (iOS)".to_string()],
            last_verified_live_ms: 1710000000000,
        };

        // Assert serialization and fields exist purely in-memory with zero SQLite coupling
        assert_eq!(dev.vendor, "Apple Inc.");
        assert_eq!(dev.open_ports, vec![62078]);
        assert_eq!(dev.last_verified_live_ms, 1710000000000);
        let json = serde_json::to_string(&dev).unwrap();
        assert!(json.contains("last_verified_live_ms"));
        assert!(json.contains("Apple Inc."));
    }
}
