use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

pub async fn grab_banner(
    target: IpAddr,
    port: u16,
    probe: Option<&[u8]>,
    read_timeout: Duration,
) -> Result<Vec<u8>, String> {
    let addr = SocketAddr::new(target, port);

    let mut stream = timeout(Duration::from_secs(2), TcpStream::connect(addr))
        .await
        .map_err(|_| "Connection timeout".to_string())?
        .map_err(|e| format!("Connection failed: {e}"))?;

    // Send probe if provided
    if let Some(data) = probe {
        if !data.is_empty() {
            stream
                .write_all(data)
                .await
                .map_err(|e| format!("Write failed: {e}"))?;
        }
    }

    // Read response
    let mut buf = vec![0u8; 8192];
    match timeout(read_timeout, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            buf.truncate(n);
            Ok(buf)
        }
        Ok(Ok(_)) => Err("Empty response".to_string()),
        Ok(Err(e)) => Err(format!("Read error: {e}")),
        Err(_) => Err("Read timeout".to_string()),
    }
}
