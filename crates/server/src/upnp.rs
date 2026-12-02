use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{info, warn};

const SSDP_ADDR: &str = "239.255.255.250:1900";
const SSDP_MSEARCH: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

/// Best-effort UPnP IGD port mapping for UDP `ports` and external IP discovery.
/// Returns `Some(external_ip)` if the router responded with an external IPv4 address.
pub async fn try_upnp_forward(ports: &[u16]) -> Option<IpAddr> {
    let local_ip = detect_local_ipv4()?;
    let location = discover_igd_location().await?;
    let (host_port, base_path) = parse_http_url(&location)?;
    let control_path = fetch_control_path(&host_port, &base_path).await?;

    for &port in ports {
        if let Err(e) = add_udp_mapping(&host_port, &control_path, local_ip, port).await {
            warn!(port, error = %e, "UPnP UDP port mapping failed");
        } else {
            info!(port, %local_ip, "UPnP mapped external UDP port to local host");
        }
    }

    get_external_ip(&host_port, &control_path).await
}

fn detect_local_ipv4() -> Option<Ipv4Addr> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

async fn discover_igd_location() -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target: SocketAddr = SSDP_ADDR.parse().ok()?;
    sock.send_to(SSDP_MSEARCH, target).await.ok()?;

    let mut buf = [0u8; 2048];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text = std::str::from_utf8(&buf[..len]).ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("LOCATION:").or_else(|| line.strip_prefix("location:")) {
            return Some(rest.trim().to_string());
        }
    }
    None
}

fn parse_http_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    Some((host_port.to_string(), path.to_string()))
}

async fn http_request(host_port: &str, req: &str) -> Option<String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(host_port))
        .await
        .ok()?
        .ok()?;
    stream.write_all(req.as_bytes()).await.ok()?;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut buf)).await;
    String::from_utf8(buf).ok()
}

async fn fetch_control_path(host_port: &str, desc_path: &str) -> Option<String> {
    let req = format!(
        "GET {desc_path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    let body = http_request(host_port, &req).await?;
    for svc in ["WANIPConnection", "WANPPPConnection"] {
        if let Some(pos) = body.find(svc) {
            let slice = &body[pos..];
            if let Some(start) = slice.find("<controlURL>") {
                let after = &slice[start + "<controlURL>".len()..];
                if let Some(end) = after.find("</controlURL>") {
                    let ctrl = after[..end].trim();
                    if ctrl.starts_with('/') {
                        return Some(ctrl.to_string());
                    }
                    return Some(format!("/{ctrl}"));
                }
            }
        }
    }
    None
}

async fn soap_call(host_port: &str, control_path: &str, action: &str, body_xml: &str) -> Option<String> {
    let envelope = format!(
        "<?xml version=\"1.0\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\r\n\
         <s:Body>{body_xml}</s:Body></s:Envelope>"
    );
    let req = format!(
        "POST {control_path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"urn:schemas-upnp-org:service:WANIPConnection:1#{action}\"\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {envelope}",
        envelope.len()
    );
    http_request(host_port, &req).await
}

async fn add_udp_mapping(
    host_port: &str,
    control_path: &str,
    local_ip: Ipv4Addr,
    port: u16,
) -> anyhow::Result<()> {
    let body = format!(
        "<u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
         <NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{port}</NewExternalPort>\
         <NewProtocol>UDP</NewProtocol>\
         <NewInternalPort>{port}</NewInternalPort>\
         <NewInternalClient>{local_ip}</NewInternalClient>\
         <NewEnabled>1</NewEnabled>\
         <NewPortMappingDescription>Rustify</NewPortMappingDescription>\
         <NewLeaseDuration>3600</NewLeaseDuration>\
         </u:AddPortMapping>"
    );
    let resp = soap_call(host_port, control_path, "AddPortMapping", &body)
        .await
        .ok_or_else(|| anyhow::anyhow!("no UPnP response"))?;
    if !resp.contains("200 OK") && !resp.contains("AddPortMappingResponse") {
        anyhow::bail!("UPnP AddPortMapping rejected");
    }
    Ok(())
}

async fn get_external_ip(host_port: &str, control_path: &str) -> Option<IpAddr> {
    let body = "<u:GetExternalIPAddress xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>";
    let resp = soap_call(host_port, control_path, "GetExternalIPAddress", body).await?;
    let start = resp.find("<NewExternalIPAddress>")? + "<NewExternalIPAddress>".len();
    let end = resp[start..].find("</NewExternalIPAddress>")? + start;
    resp[start..end].trim().parse().ok()
}
