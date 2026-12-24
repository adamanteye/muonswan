//! optional read-only metrics listener on the daemon's compio runtime.

use std::{io, net::SocketAddr, path::PathBuf, time::Duration};

use compio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use futures::StreamExt;
use socket2::{Domain, Socket, Type};

use super::super::state::Shared;
use super::{Registry, render::render, vici};

pub fn start(
    shared: Shared,
    address: SocketAddr,
    vici_socket: PathBuf,
) -> io::Result<()> {
    let socket = Socket::new(Domain::for_address(address), Type::STREAM, None)?;
    // the IPv6 wildcard must also serve IPv4 scrapers regardless of bindv6only.
    if address.is_ipv6() && address.ip().is_unspecified() {
        socket.set_only_v6(false)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&address.into())?;
    socket.listen(16)?;
    let listener = TcpListener::from_std(socket.into())?;
    shared.borrow_mut().metrics = Some(Registry::default());
    eprintln!("muonswan: serving /metrics on {}", listener.local_addr()?);
    let resolver = shared.clone();
    compio::runtime::spawn(async move {
        vici::resolve(resolver, &vici_socket).await;
    })
    .detach();
    compio::runtime::spawn(async move {
        // bound slow or disconnected clients independently of the control socket.
        listener
            .incoming()
            .for_each_concurrent(8, |stream| async {
                if let Ok(socket) = stream {
                    let _ = timeout(Duration::from_secs(5), serve(socket, &shared)).await;
                } else {
                    // a full descriptor table must not spin on the packet runtime.
                    compio::time::sleep(Duration::from_secs(1)).await;
                }
            })
            .await;
    })
    .detach();
    Ok(())
}

async fn serve(mut socket: TcpStream, shared: &Shared) -> io::Result<()> {
    let mut request = Vec::with_capacity(8192);
    let (status, body) = loop {
        let compio::BufResult(result, buffer) = socket.append(request).await;
        // EOF before a complete HTTP header leaves no request to serve.
        if result? == 0 {
            return Ok(());
        }
        request = buffer;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Request::new(&mut headers);
        // wait for fragmented headers, but never grow the request buffer.
        match parsed.parse(&request) {
            Ok(httparse::Status::Partial) if request.len() < request.capacity() => {
                continue;
            }
            Ok(httparse::Status::Complete(_)) => match (parsed.method, parsed.path) {
                (Some("GET"), Some("/metrics")) => {
                    break ("200 OK", render(&shared.borrow()));
                }
                _ => break ("404 Not Found", String::new()),
            },
            _ => break ("400 Bad Request", String::new()),
        }
    };
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(header).await.0?;
    socket.write_all(body).await.0
}
