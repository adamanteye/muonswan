//! carry the upstream tarpc messages over a compio Unix stream.

use std::{
    collections::BTreeMap,
    io,
    os::fd::AsFd,
    rc::Rc,
    time::{Duration, Instant},
};

use bincode::Options;
use compio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};
use futures::{
    FutureExt, StreamExt,
    future::{AbortHandle, Abortable},
    stream::{FuturesUnordered, try_unfold},
};
use kernel_rust_protocol::{
    Kernel, KernelRequest, KernelResponse, notification::Notification,
};
use tarpc::{ClientMessage, Request, Response, ServerError, server::Serve};
use zeroize::Zeroizing;

use super::{service::Service, state::Shared};

const FRAME_LIMIT: usize = 8 * 1024 * 1024;
const REQUEST_LIMIT: usize = 64;

pub async fn listen(listener: UnixListener, shared: Shared) -> io::Result<()> {
    loop {
        let (socket, _) = listener.accept().await?;
        let shared = shared.clone();
        compio::runtime::spawn(async move {
            if let Err(error) = serve(socket, shared).await {
                eprintln!("muonswan: kernel-rust connection ended: {error}");
            }
        })
        .detach();
    }
}

async fn serve(socket: UnixStream, shared: Shared) -> io::Result<()> {
    let notification = Rc::new(Notification::new()?);
    let std_socket =
        std::os::unix::net::UnixStream::from(socket.as_fd().try_clone_to_owned()?);
    notification.send(&std_socket)?;
    let service = Service::new(shared, notification);
    let result = exchange(socket, &service).await;
    service.disconnected();
    result
}

async fn exchange(socket: UnixStream, service: &Service) -> io::Result<()> {
    let (reader, mut writer) = socket.into_split();
    let incoming = try_unfold(reader, |mut reader| async {
        Ok::<_, io::Error>(
            read_message(&mut reader).await?.map(|message| (message, reader)),
        )
    });
    futures::pin_mut!(incoming);
    let mut requests = FuturesUnordered::new();
    let mut active = BTreeMap::<u64, AbortHandle>::new();
    let mut was_connected = false;
    loop {
        futures::select! {
            message = incoming.next().fuse() => {
                let Some(message) = message else { return Ok(()) };
                match message? {
                    ClientMessage::Request(request) => {
                        // cap per-connection work and reject ambiguous request IDs.
                        if active.len() >= REQUEST_LIMIT || active.contains_key(&request.id) {
                            return Err(io::ErrorKind::InvalidData.into());
                        }
                        let (cancel, registration) = AbortHandle::new_pair();
                        active.insert(request.id, cancel);
                        let service = service.clone();
                        requests.push(async move {
                            let id = request.id;
                            (id, Abortable::new(dispatch(service, request), registration).await)
                        });
                    }
                    ClientMessage::Cancel { request_id, .. } => {
                        if let Some(request) = active.get(&request_id) {
                            request.abort();
                        }
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
            },
            completed = requests.select_next_some() => {
                let (request_id, result) = completed;
                active.remove(&request_id);
                if let Ok(message) = result {
                    write_message(&mut writer, Response { request_id, message }).await?;
                }
                let connected = service.connected();
                // once an owned session ends, close this connection after its final response.
                if was_connected && !connected {
                    return Ok(());
                }
                was_connected |= connected;
            },
        }
    }
}

async fn dispatch(
    service: Service,
    request: Request<KernelRequest>,
) -> Result<KernelResponse, ServerError> {
    let timed_out =
        || ServerError::new(io::ErrorKind::TimedOut, "request deadline exceeded".into());
    let timeout = request.context.deadline.saturating_duration_since(Instant::now());
    // an expired request must not mutate the session.
    if timeout.is_zero() {
        return Err(timed_out());
    }
    compio::time::timeout(
        timeout,
        service.serve().serve(request.context, request.message),
    )
    .await
    .map_err(|_| timed_out())?
}

async fn read_message(
    socket: &mut UnixStream,
) -> io::Result<Option<ClientMessage<KernelRequest>>> {
    let compio::BufResult(result, header) = socket.read_exact([0; 4]).await;
    if let Err(error) = result {
        return if error.kind() == io::ErrorKind::UnexpectedEof {
            Ok(None)
        } else {
            Err(error)
        };
    }
    let len = u32::from_be_bytes(header) as usize;
    // the plugin uses a four-byte big-endian prefix with an eight-MiB frame cap.
    if len > FRAME_LIMIT {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let compio::BufResult(result, bytes) = socket.read_exact(vec![0; len]).await;
    let bytes = Zeroizing::new(bytes);
    result?;
    bincode::DefaultOptions::new()
        .with_limit(FRAME_LIMIT as u64)
        .deserialize(&bytes)
        .map(Some)
        .map_err(io::Error::other)
}

async fn write_message(
    socket: &mut UnixStream,
    response: Response<KernelResponse>,
) -> io::Result<()> {
    let options = bincode::DefaultOptions::new().with_limit(FRAME_LIMIT as u64);
    let len = options.serialized_size(&response).map_err(io::Error::other)? as u32;
    let mut frame = Vec::with_capacity(4 + len as usize);
    frame.extend_from_slice(&len.to_be_bytes());
    options
        .serialize_into(&mut frame, &response)
        .map_err(io::Error::other)?;
    let compio::BufResult(result, _) =
        compio::time::timeout(Duration::from_secs(10), socket.write_all(frame))
            .await
            .map_err(io::Error::other)?;
    result
}
