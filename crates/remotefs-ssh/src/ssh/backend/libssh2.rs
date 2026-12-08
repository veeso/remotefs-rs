use std::fmt;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use remotefs::fs::{
    FileType, Metadata, ReadOptions, ReadStream, RemoteRead, RemoteWrite, SetMetadata, UnixPex,
    WriteStream,
};
use remotefs::{File, RemoteError, RemoteErrorType, RemoteResult};
use socket2::{Domain, Protocol, Socket, Type};
use ssh2::{FileStat, OpenType, RenameFlags};
use ssh2_config::{ForwardDestination, ForwardListen};

use super::{MAX_FORWARD_CONNECTIONS, SshSession, interface, socket};
use crate::ssh::backend::Sftp;
use crate::ssh::backend::forward::{
    ChannelIo, ForwardConnection, ForwardWorker, tcp_remote_forward_endpoint,
};
use crate::ssh::backend::keepalive::ServerKeepalive;
use crate::ssh::config::Config;
use crate::ssh::stream::RangedRead;
use crate::utils::path as path_utils;
use crate::{SftpSymlinkOrder, SshAgentIdentity, SshOpts};

/// An implementation of [`SshSession`] using libssh2 as the backend.
pub struct LibSsh2Session {
    symlink_order: SftpSymlinkOrder,
    remote_forward_ports: Vec<u16>,
    remote_forward_worker: Option<ForwardWorker>,
    server_keepalives: Vec<ServerKeepalive>,
    session: Mutex<ssh2::Session>,
}

impl fmt::Debug for LibSsh2Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibSsh2Session")
            .field("remote_forward_ports", &self.remote_forward_ports)
            .finish_non_exhaustive()
    }
}

impl LibSsh2Session {
    fn session(&self) -> MutexGuard<'_, ssh2::Session> {
        self.session.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct LibSsh2Transport {
    session: ssh2::Session,
    socket: TcpStream,
}

/// A wrapper around [`ssh2::Sftp`] to provide a SFTP client for [`LibSsh2Session`]
pub struct LibSsh2Sftp {
    symlink_order: SftpSymlinkOrder,
    inner: ssh2::Sftp,
    #[cfg(any(windows, test))]
    session: ssh2::Session,
}

impl fmt::Debug for LibSsh2Sftp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LibSsh2Sftp").finish_non_exhaustive()
    }
}

/// Authentication method
#[derive(Debug, Clone, PartialEq, Eq)]
enum Authentication {
    RsaKey {
        private_key: PathBuf,
        certificate: Option<PathBuf>,
    },
    Password(String),
}

impl SshSession for LibSsh2Session {
    type Sftp = LibSsh2Sftp;

    fn connect(opts: &SshOpts) -> RemoteResult<Self> {
        let ssh_config = Config::try_from(opts)?;
        debug!("Connecting to '{}'", ssh_config.address);
        let (mut transport, mut server_keepalives) = connect_libssh2_transport(opts, &ssh_config)?;
        authenticate_libssh2_session(&mut transport.session, opts, &ssh_config)?;
        if let Some(server_keepalive) = libssh2_server_keepalive(&transport, &ssh_config)? {
            server_keepalives.push(server_keepalive);
        }
        // Stop the destination first, then each preceding jump host.
        server_keepalives.reverse();
        let (remote_forward_worker, remote_forward_ports) =
            setup_libssh2_remote_forwards(opts, &ssh_config)?;
        let session = transport.session;
        let detected = SftpSymlinkOrder::from_banner(
            session.banner_bytes().unwrap_or_default(),
            SftpSymlinkOrder::TargetFirst,
        );
        Ok(Self {
            symlink_order: opts.symlink_order(detected),
            session: Mutex::new(session),
            remote_forward_ports,
            remote_forward_worker,
            server_keepalives,
        })
    }

    fn disconnect(&self) -> RemoteResult<()> {
        let session = self.session();
        if let Some(worker) = &self.remote_forward_worker {
            worker.stop();
        }
        let mut interrupted = false;
        for server_keepalive in &self.server_keepalives {
            interrupted |= server_keepalive.stop();
        }
        if interrupted {
            let _ = session.disconnect(None, "Mandi!", None);
            return Ok(());
        }
        session
            .disconnect(None, "Mandi!", None)
            .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))
    }

    fn remote_forward_ports(&self) -> &[u16] {
        &self.remote_forward_ports
    }

    fn authenticated(&self) -> RemoteResult<bool> {
        Ok(self.session().authenticated())
    }

    fn banner(&self) -> RemoteResult<Option<String>> {
        Ok(self.session().banner().map(String::from))
    }

    fn cmd<S>(&self, cmd: S) -> RemoteResult<(u32, String)>
    where
        S: AsRef<str>,
    {
        let output = perform_shell_cmd(
            &self.session(),
            format!("{cmd}; echo $?", cmd = cmd.as_ref()),
        )?;
        if let Some(index) = output.trim().rfind('\n') {
            trace!("Read from stdout: '{output}'");
            let actual_output = (output[0..index + 1]).to_string();
            trace!("Actual output '{actual_output}'");
            trace!("Parsing return code '{}'", output[index..].trim());
            let rc = match u32::from_str(output[index..].trim()).ok() {
                Some(val) => val,
                None => {
                    return Err(RemoteError::with_message(
                        RemoteErrorType::ProtocolError,
                        "Failed to get command exit code",
                    ));
                }
            };
            debug!(r#"Command output: "{actual_output}"; exit code: {rc}"#);
            Ok((rc, actual_output))
        } else {
            match u32::from_str(output.trim()).ok() {
                Some(val) => Ok((val, String::new())),
                None => Err(RemoteError::with_message(
                    RemoteErrorType::ProtocolError,
                    "Failed to get command exit code",
                )),
            }
        }
    }

    fn scp_recv(&self, path: &Path, opts: &ReadOptions) -> RemoteResult<ReadStream> {
        let session = self.session();
        session.set_blocking(true);
        let (channel, stat) = session.scp_recv(path).map_err(|err| {
            error!("Could not receive file over SCP: {err}");
            RemoteError::with_source(RemoteErrorType::CouldNotOpenFile, err)
        })?;
        drop(session);
        let reader = LibSsh2ScpReader {
            channel: Some(channel),
            remaining: stat.size(),
        };
        let reader = RangedRead::skip_and_limit(reader, opts).map_err(RemoteError::from)?;
        Ok(ReadStream::new(reader))
    }

    fn scp_send(
        &self,
        remote_path: &Path,
        mode: i32,
        size: u64,
        times: Option<(u64, u64)>,
    ) -> RemoteResult<WriteStream> {
        let session = self.session();
        session.set_blocking(true);
        let channel = session
            .scp_send(remote_path, mode, size, times)
            .map_err(|err| {
                error!("Could not send file over SCP: {err}");
                RemoteError::with_source(RemoteErrorType::FileCreateDenied, err)
            })?;
        Ok(WriteStream::new(LibSsh2ScpWriter {
            channel: Some(channel),
        }))
    }

    fn sftp(&self) -> RemoteResult<Self::Sftp> {
        let session = self.session();
        session.set_blocking(true);

        Ok(LibSsh2Sftp {
            symlink_order: self.symlink_order,
            #[cfg(any(windows, test))]
            session: session.clone(),
            inner: session
                .sftp()
                .map_err(|err| RemoteError::with_source(RemoteErrorType::ProtocolError, err))?,
        })
    }
}

fn connect_libssh2_transport(
    opts: &SshOpts,
    destination: &Config,
) -> RemoteResult<(LibSsh2Transport, Vec<ServerKeepalive>)> {
    let proxy_jumps = destination.proxy_jump_configs(opts)?;
    let Some(first_jump) = proxy_jumps.first() else {
        return connect_libssh2_direct(opts, destination).map(|transport| (transport, Vec::new()));
    };

    let mut server_keepalives = Vec::new();
    let mut transport = connect_libssh2_direct(opts, first_jump)?;
    authenticate_libssh2_session(&mut transport.session, opts, first_jump)?;
    if let Some(server_keepalive) = libssh2_server_keepalive(&transport, first_jump)? {
        server_keepalives.push(server_keepalive);
    }
    for next_hop in proxy_jumps
        .iter()
        .skip(1)
        .chain(std::iter::once(destination))
    {
        transport = connect_libssh2_through_jump(opts, &transport.session, next_hop)?;
        if !std::ptr::eq(next_hop, destination) {
            authenticate_libssh2_session(&mut transport.session, opts, next_hop)?;
            if let Some(server_keepalive) = libssh2_server_keepalive(&transport, next_hop)? {
                server_keepalives.push(server_keepalive);
            }
        }
    }
    Ok((transport, server_keepalives))
}

fn libssh2_server_keepalive(
    transport: &LibSsh2Transport,
    config: &Config,
) -> RemoteResult<Option<ServerKeepalive>> {
    let Some(interval) = config
        .params
        .server_alive_interval
        .filter(|interval| !interval.is_zero())
    else {
        return Ok(None);
    };
    transport
        .session
        .set_keepalive(true, interval.as_secs().min(u64::from(u32::MAX)) as u32);
    let socket = transport
        .socket
        .try_clone()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    let session = transport.session.clone();
    Ok(ServerKeepalive::spawn(
        interval,
        move || {
            let _ = socket.shutdown(Shutdown::Both);
        },
        move || match session.keepalive_send() {
            Ok(_) => true,
            Err(err) => {
                warn!("failed to send SSH server keepalive: {err}");
                false
            }
        },
    ))
}

struct LibSsh2ForwardListener {
    listener: ssh2::Listener,
    destination: Option<ForwardDestination>,
    connect_timeout: Duration,
}

impl ChannelIo for ssh2::Channel {
    fn read_channel(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        Read::read(self, buffer)
    }

    fn write_channel(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        Write::write(self, buffer)
    }

    fn is_eof(&self) -> bool {
        ssh2::Channel::eof(self)
    }

    fn send_eof(&mut self) -> std::io::Result<()> {
        ssh2::Channel::send_eof(self).map_err(Into::into)
    }

    fn close(&mut self) {
        let _ = ssh2::Channel::close(self);
    }
}

fn setup_libssh2_remote_forwards(
    opts: &SshOpts,
    config: &Config,
) -> RemoteResult<(Option<ForwardWorker>, Vec<u16>)> {
    if config.params.remote_forward.is_empty() {
        return Ok((None, Vec::new()));
    }
    #[cfg(not(unix))]
    if config
        .params
        .remote_forward
        .iter()
        .any(|forward| matches!(forward.destination, Some(ForwardDestination::UnixSocket(_))))
    {
        return Err(RemoteError::with_message(
            RemoteErrorType::UnsupportedFeature,
            "Unix socket RemoteForward destinations are unavailable on this platform",
        ));
    }
    if let Some(forward) = config
        .params
        .remote_forward
        .iter()
        .find(|forward| matches!(forward.listen, ForwardListen::UnixSocket(_)))
    {
        return Err(RemoteError::with_message(
            RemoteErrorType::UnsupportedFeature,
            format!(
                "libssh2 cannot create Unix socket RemoteForward listener {}",
                forward.listen
            ),
        ));
    }

    let (mut transport, mut server_keepalives) = connect_libssh2_transport(opts, config)?;
    authenticate_libssh2_session(&mut transport.session, opts, config)?;
    if let Some(server_keepalive) = libssh2_server_keepalive(&transport, config)? {
        server_keepalives.push(server_keepalive);
    }
    server_keepalives.reverse();
    let mut listeners = Vec::new();
    let mut remote_forward_ports = Vec::new();
    for forward in &config.params.remote_forward {
        let (host, port) = tcp_remote_forward_endpoint(&forward.listen)
            .expect("Unix socket listeners were rejected above");
        let (listener, actual_port) = transport
            .session
            .channel_forward_listen(port, host, None)
            .map_err(|err| {
                RemoteError::with_message(
                    RemoteErrorType::ProtocolError,
                    format!(
                        "Could not configure RemoteForward {}: {err}",
                        forward.listen
                    ),
                )
            })?;
        debug!(
            "RemoteForward {} listening on assigned port {actual_port}",
            forward.listen
        );
        remote_forward_ports.push(actual_port);
        listeners.push(LibSsh2ForwardListener {
            listener,
            destination: forward.destination.clone(),
            connect_timeout: config.connection_timeout,
        });
    }

    transport.session.set_blocking(false);
    let cancelled = Arc::new(AtomicBool::new(false));
    let worker_cancelled = cancelled.clone();
    let worker = std::thread::spawn(move || {
        let server_keepalives = server_keepalives;
        let mut listeners = listeners;
        let mut connections = Vec::<ForwardConnection<ssh2::Channel>>::new();
        while !worker_cancelled.load(Ordering::Acquire) {
            let mut progressed = false;
            for listener in &mut listeners {
                while connections.len() < MAX_FORWARD_CONNECTIONS {
                    match listener.listener.accept() {
                        Ok(channel) => {
                            let connection = match &listener.destination {
                                Some(destination) => ForwardConnection::fixed(
                                    channel,
                                    destination,
                                    listener.connect_timeout,
                                    Arc::clone(&worker_cancelled),
                                ),
                                None => Ok(ForwardConnection::dynamic(
                                    channel,
                                    listener.connect_timeout,
                                    Arc::clone(&worker_cancelled),
                                )),
                            };
                            match connection {
                                Ok(connection) => connections.push(connection),
                                Err(err) => {
                                    warn!("Could not queue RemoteForward destination: {err}");
                                }
                            }
                            progressed = true;
                        }
                        Err(err) => {
                            let io_error: std::io::Error = err.into();
                            if io_error.kind() != std::io::ErrorKind::WouldBlock {
                                warn!("Could not accept RemoteForward connection: {io_error}");
                            }
                            break;
                        }
                    }
                }
            }

            let mut index = 0;
            while index < connections.len() {
                match connections[index].pump() {
                    Ok((true, connection_progressed)) => {
                        progressed |= connection_progressed;
                        index += 1;
                    }
                    Ok((false, connection_progressed)) => {
                        progressed |= connection_progressed;
                        connections.swap_remove(index);
                    }
                    Err(err) => {
                        warn!("RemoteForward connection failed: {err}");
                        connections.swap_remove(index);
                    }
                }
            }
            if !progressed {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        drop(connections);
        drop(listeners);
        for server_keepalive in &server_keepalives {
            let _ = server_keepalive.stop();
        }
        let _ = transport
            .session
            .disconnect(None, "RemoteForward stopped", None);
        let _ = transport.socket.shutdown(Shutdown::Both);
    });
    Ok((
        Some(ForwardWorker::new(cancelled, worker)),
        remote_forward_ports,
    ))
}

fn connect_libssh2_direct(opts: &SshOpts, config: &Config) -> RemoteResult<LibSsh2Transport> {
    let socket_addresses: Vec<SocketAddr> = config
        .address
        .to_socket_addrs()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::BadAddress, err))?
        .collect();
    let mut stream = None;
    let mut last_connection_error = None;
    for _ in 0..config.connection_attempts.max(1) {
        for socket_addr in &socket_addresses {
            trace!(
                "Trying to connect to socket address '{}' (timeout: {}s)",
                socket_addr,
                config.connection_timeout.as_secs()
            );
            match tcp_connect(
                socket_addr,
                config.connection_timeout,
                config.params.bind_address.as_deref(),
                config.params.bind_interface.as_deref(),
            ) {
                Ok(tcp_stream) => {
                    stream = Some(tcp_stream);
                    break;
                }
                Err(err) => last_connection_error = Some(err),
            }
        }
        if stream.is_some() {
            break;
        }
    }
    let stream = stream.ok_or_else(|| {
        let message = last_connection_error.map_or_else(
            || "No suitable socket address found; connection timeout".to_string(),
            |err| err.to_string(),
        );
        RemoteError::with_message(RemoteErrorType::ConnectionError, message)
    })?;
    socket::set_keepalive(&stream, config.tcp_keep_alive())
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    connect_libssh2_stream(opts, config, stream)
}

fn connect_libssh2_through_jump(
    opts: &SshOpts,
    jump_session: &ssh2::Session,
    target: &Config,
) -> RemoteResult<LibSsh2Transport> {
    let mut last_error = None;
    for attempt in 1..=target.connection_attempts.max(1) {
        let (stream, cancelled, relay) = match libssh2_tunnel_stream(
            jump_session,
            &target.resolved_host,
            target.port,
            target.connection_timeout,
        ) {
            Ok(tunnel) => tunnel,
            Err(err) if attempt < target.connection_attempts.max(1) => {
                warn!("SSH connection attempt {attempt} through ProxyJump failed: {err}");
                last_error = Some(err);
                continue;
            }
            Err(err) => return Err(err),
        };
        let result = connect_libssh2_stream(opts, target, stream);
        match result {
            Ok(session) => {
                drop(relay);
                return Ok(session);
            }
            Err(err) if attempt < target.connection_attempts.max(1) => {
                cancelled.store(true, Ordering::Release);
                let _ = relay.join();
                warn!("SSH connection attempt {attempt} through ProxyJump failed: {err}");
                last_error = Some(err);
            }
            Err(err) => {
                cancelled.store(true, Ordering::Release);
                let _ = relay.join();
                return Err(err);
            }
        }
    }
    Err(last_error.expect("at least one connection attempt"))
}

fn connect_libssh2_stream(
    opts: &SshOpts,
    config: &Config,
    stream: TcpStream,
) -> RemoteResult<LibSsh2Transport> {
    let socket = stream
        .try_clone()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    let mut session = ssh2::Session::new()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    session.set_timeout(config.connection_timeout.as_millis().min(u32::MAX.into()) as u32);
    session.set_tcp_stream(stream);
    set_algo_prefs(&mut session, opts, config)?;
    session.handshake().map_err(|err| {
        error!("SSH handshake failed: {err}");
        RemoteError::with_source(RemoteErrorType::ProtocolError, err)
    })?;
    Ok(LibSsh2Transport { session, socket })
}

fn authenticate_libssh2_session(
    session: &mut ssh2::Session,
    opts: &SshOpts,
    config: &Config,
) -> RemoteResult<()> {
    let pubkey_authentication = config.pubkey_authentication();
    if pubkey_authentication && let Some(agent_identity) = &opts.ssh_agent_identity {
        match session_auth_with_agent(
            session,
            &config.username,
            agent_identity,
            config.params.pubkey_accepted_algorithms.algorithms(),
        ) {
            Ok(()) => return Ok(()),
            Err(err) => error!("Could not authenticate with ssh agent: {err}"),
        }
    }

    let mut methods = Vec::new();
    if pubkey_authentication {
        if let Some(private_key) = opts.key_storage.as_ref().and_then(|storage| {
            storage
                .resolve(&config.host, &config.username)
                .or_else(|| storage.resolve(&config.resolved_host, &config.username))
        }) {
            methods.push(Authentication::RsaKey {
                private_key,
                certificate: config.certificate_file(),
            });
        }
        if let Some(identity_files) = config.params.identity_file.as_deref() {
            methods.extend(identity_files.iter().cloned().map(|private_key| {
                Authentication::RsaKey {
                    private_key,
                    certificate: config.certificate_file(),
                }
            }));
        }
    }
    if let Some(password) = opts.password.as_ref() {
        methods.push(Authentication::Password(password.clone()));
    }

    let mut last_error = None;
    for method in methods {
        match session_auth(session, opts, config, method) {
            Ok(()) => return Ok(()),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        RemoteError::with_message(
            RemoteErrorType::AuthenticationFailed,
            "no authentication method provided",
        )
    }))
}

fn libssh2_tunnel_stream(
    session: &ssh2::Session,
    target_host: &str,
    target_port: u16,
    timeout: Duration,
) -> RemoteResult<(TcpStream, Arc<AtomicBool>, std::thread::JoinHandle<()>)> {
    session.set_blocking(true);
    session.set_timeout(timeout.as_millis().min(u32::MAX.into()) as u32);
    let channel = session.channel_direct_tcpip(target_host, target_port, None);
    session.set_blocking(false);
    let channel =
        channel.map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    let client = TcpStream::connect(
        listener
            .local_addr()
            .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?,
    )
    .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    let (relay, _) = listener
        .accept()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;
    let cancelled = Arc::new(AtomicBool::new(false));
    let relay_cancelled = Arc::clone(&cancelled);
    let relay = std::thread::spawn(move || {
        relay_libssh2_channel(channel, relay, &relay_cancelled);
    });
    Ok((client, cancelled, relay))
}

fn relay_libssh2_channel(
    mut channel: ssh2::Channel,
    mut socket: TcpStream,
    cancelled: &AtomicBool,
) {
    let _ = socket.set_nonblocking(true);
    let mut socket_eof = false;
    let mut channel_eof = false;
    let mut channel_eof_sent = false;
    let mut to_channel = Vec::new();
    let mut to_socket = Vec::new();
    let mut buffer = [0_u8; 32 * 1024];

    while !cancelled.load(Ordering::Acquire) {
        let mut progressed = false;
        if !socket_eof && to_channel.is_empty() {
            match socket.read(&mut buffer) {
                Ok(0) => socket_eof = true,
                Ok(read) => {
                    to_channel.extend_from_slice(&buffer[..read]);
                    progressed = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if !to_channel.is_empty() {
            match channel.write(&to_channel) {
                Ok(written) => {
                    to_channel.drain(..written);
                    progressed = written > 0;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if socket_eof && to_channel.is_empty() && !channel_eof_sent {
            channel_eof_sent = channel.send_eof().is_ok();
        }

        if !channel_eof && to_socket.is_empty() {
            match channel.read(&mut buffer) {
                Ok(0) => channel_eof = true,
                Ok(read) => {
                    to_socket.extend_from_slice(&buffer[..read]);
                    progressed = true;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if !to_socket.is_empty() {
            match socket.write(&to_socket) {
                Ok(written) => {
                    to_socket.drain(..written);
                    progressed = written > 0;
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if channel_eof && to_socket.is_empty() {
            let _ = socket.shutdown(Shutdown::Write);
            if socket_eof {
                break;
            }
        }
        if !progressed {
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// Closes an SCP channel: EOF, wait for the peer EOF, close, wait for close.
fn close_scp_channel(mut channel: ssh2::Channel) -> RemoteResult<()> {
    channel
        .send_eof()
        .and_then(|()| channel.wait_eof())
        .and_then(|()| channel.close())
        .and_then(|()| channel.wait_close())
        .map_err(|err| {
            error!("Failed to close SCP channel: {err}");
            RemoteError::with_source(RemoteErrorType::ProtocolError, err)
        })
}

/// SCP download bounded to the size announced by the server.
struct LibSsh2ScpReader {
    channel: Option<ssh2::Channel>,
    remaining: u64,
}

impl Read for LibSsh2ScpReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let channel = self
            .channel
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "SCP channel finished"))?;
        let max = buf
            .len()
            .min(usize::try_from(self.remaining).unwrap_or(usize::MAX));
        let read = channel.read(&mut buf[..max])?;
        self.remaining -= read as u64;
        Ok(read)
    }
}

impl RemoteRead for LibSsh2ScpReader {
    fn finish(mut self: Box<Self>) -> RemoteResult<()> {
        let mut discarded = [0_u8; 64 * 1024];
        while self.remaining > 0 {
            let count = self.read(&mut discarded).map_err(RemoteError::from)?;
            if count == 0 {
                break;
            }
        }
        match self.channel.take() {
            Some(channel) => close_scp_channel(channel),
            None => Ok(()),
        }
    }
}

impl Drop for LibSsh2ScpReader {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take() {
            debug!("Dropping unfinished SCP recv channel");
            if let Err(err) = close_scp_channel(channel) {
                warn!("Failed to clean up abandoned SCP recv channel: {err}");
            }
        }
    }
}

/// SCP upload; `finish` sends EOF and waits for the channel to close.
struct LibSsh2ScpWriter {
    channel: Option<ssh2::Channel>,
}

impl Write for LibSsh2ScpWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.channel
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "SCP channel finished"))?
            .write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.channel
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "SCP channel finished"))?
            .flush()
    }
}

impl RemoteWrite for LibSsh2ScpWriter {
    fn finish(mut self: Box<Self>) -> RemoteResult<()> {
        match self.channel.take() {
            Some(mut channel) => {
                channel.flush().map_err(RemoteError::from)?;
                close_scp_channel(channel)
            }
            None => Ok(()),
        }
    }
}

impl Drop for LibSsh2ScpWriter {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take() {
            debug!("Dropping unfinished SCP send channel");
            if let Err(err) = close_scp_channel(channel) {
                warn!("Failed to clean up abandoned SCP send channel: {err}");
            }
        }
    }
}

/// libssh2 session error codes (`LIBSSH2_ERROR_*`) surfaced through `ssh2::ErrorCode::Session`.
const LIBSSH2_ERROR_FILE: i32 = -16;
const LIBSSH2_ERROR_EAGAIN: i32 = -37;

/// Builds the remote path of the entry `name` listed in `dirname`, always with `/` separators.
///
/// `\` in `dirname` is treated as a separator when `backslash_is_separator` is
/// set, while `name` is appended verbatim. Returns `None` for the `.` and `..`
/// entries.
fn readdir_entry_path(
    dirname: &Path,
    name: &Path,
    backslash_is_separator: bool,
) -> Option<PathBuf> {
    if name == Path::new(".") || name == Path::new("..") {
        return None;
    }
    Some(path_utils::join_with(
        dirname.as_os_str(),
        name.as_os_str(),
        backslash_is_separator,
    ))
}

/// Maps an SFTP failure onto a typed remotefs error, keeping `err` as the source.
fn sftp_error(err: ssh2::Error, fallback: RemoteErrorType) -> RemoteError {
    let kind = match err.code() {
        ssh2::ErrorCode::SFTP(code) => super::sftp_error_kind(code as u32, fallback),
        _ => fallback,
    };
    RemoteError::with_source(kind, err)
}

/// Seekable SFTP download; the handle closes on drop.
struct LibSsh2SftpReader(ssh2::File);

impl Read for LibSsh2SftpReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl RemoteRead for LibSsh2SftpReader {
    fn seekable(&self) -> bool {
        true
    }

    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.0.seek(position)
    }
}

/// Seekable SFTP upload; `finish` flushes and closes the handle.
struct LibSsh2SftpWriter(ssh2::File);

impl Write for LibSsh2SftpWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl RemoteWrite for LibSsh2SftpWriter {
    fn seekable(&self) -> bool {
        true
    }

    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.0.seek(position)
    }

    fn finish(mut self: Box<Self>) -> RemoteResult<()> {
        self.0.flush().map_err(RemoteError::from)
    }
}

impl Sftp for LibSsh2Sftp {
    fn mkdir(&self, path: &Path, mode: i32) -> RemoteResult<()> {
        self.inner.mkdir(path, mode).map_err(|err| {
            RemoteError::with_message(
                RemoteErrorType::FileCreateDenied,
                format!(
                    "Could not create directory '{path}': {err}",
                    path = path.display()
                ),
            )
        })
    }

    fn open_read(&self, path: &Path, opts: &ReadOptions) -> RemoteResult<ReadStream> {
        let mut file = self
            .inner
            .open(path)
            .map_err(|err| sftp_error(err, RemoteErrorType::CouldNotOpenFile))?;
        if let Some(offset) = opts.offset {
            file.seek(SeekFrom::Start(offset))
                .map_err(RemoteError::from)?;
        }
        let reader = LibSsh2SftpReader(file);
        if opts.offset.is_some() || opts.length.is_some() {
            Ok(ReadStream::new(RangedRead::new(reader, opts.length)))
        } else {
            Ok(ReadStream::new(reader))
        }
    }

    fn open_write(
        &self,
        path: &Path,
        flags: super::WriteMode,
        mode: i32,
    ) -> RemoteResult<WriteStream> {
        let flags = match flags {
            super::WriteMode::Append => {
                ssh2::OpenFlags::WRITE | ssh2::OpenFlags::APPEND | ssh2::OpenFlags::CREATE
            }
            super::WriteMode::Truncate => {
                ssh2::OpenFlags::WRITE | ssh2::OpenFlags::CREATE | ssh2::OpenFlags::TRUNCATE
            }
        };

        self.inner
            .open_mode(path, flags, mode, OpenType::File)
            .map(|file| WriteStream::new(LibSsh2SftpWriter(file)))
            .map_err(|err| sftp_error(err, RemoteErrorType::FileCreateDenied))
    }

    fn readdir(&self, dirname: &Path) -> RemoteResult<Vec<remotefs::File>> {
        // `ssh2::Sftp::readdir` joins each name with `Path::join`, which on
        // Windows reinterprets `\` and drive prefixes inside remote names, so
        // read the bare names from the directory handle instead. On Windows
        // `ssh2` sends `dirname` with every `\` turned into `/`, so entries
        // are built under that same directory.
        let mut dir = self
            .inner
            .opendir(dirname)
            .map_err(|err| sftp_error(err, RemoteErrorType::StatFailed))?;
        let mut files = Vec::new();
        loop {
            match dir.readdir() {
                Ok((name, metadata)) => {
                    if let Some(path) = readdir_entry_path(dirname, &name, cfg!(windows)) {
                        files.push(self.make_fsentry(&path, &metadata));
                    }
                }
                Err(err) if err.code() == ssh2::ErrorCode::Session(LIBSSH2_ERROR_FILE) => {
                    break;
                }
                Err(err) if err.code() == ssh2::ErrorCode::Session(LIBSSH2_ERROR_EAGAIN) => {}
                Err(err) => return Err(sftp_error(err, RemoteErrorType::StatFailed)),
            }
        }
        Ok(files)
    }

    fn rename(&self, src: &Path, dest: &Path) -> RemoteResult<()> {
        self.inner
            .rename(src, dest, Some(RenameFlags::OVERWRITE))
            .map_err(|err| sftp_error(err, RemoteErrorType::FileCreateDenied))
    }

    fn rmdir(&self, path: &Path) -> RemoteResult<()> {
        self.inner
            .rmdir(path)
            .map_err(|err| sftp_error(err, RemoteErrorType::CouldNotRemoveFile))
    }

    fn set_metadata(&self, path: &Path, metadata: &SetMetadata) -> RemoteResult<()> {
        self.inner
            .setstat(path, Self::set_metadata_to_filestat(metadata))
            .map_err(|err| sftp_error(err, RemoteErrorType::StatFailed))
    }

    fn stat(&self, filename: &Path) -> RemoteResult<File> {
        self.inner
            .lstat(filename)
            .map(|metadata| self.make_fsentry(filename, &metadata))
            .map_err(|err| sftp_error(err, RemoteErrorType::StatFailed))
    }

    fn symlink(&self, target: &Path, path: &Path) -> RemoteResult<()> {
        let (first, second) = self.symlink_order.operands(path, target);
        // On Windows ssh2 rejects non-Unicode operands and rewrites backslashes in the target.
        #[cfg(any(windows, test))]
        if target.as_os_str().as_encoded_bytes().contains(&b'\\')
            || cfg!(windows) && (path.to_str().is_none() || target.to_str().is_none())
        {
            let protocol_error =
                |err| RemoteError::with_source(RemoteErrorType::ProtocolError, err);
            let mut channel = self.session.channel_session().map_err(protocol_error)?;
            channel.subsystem("sftp").map_err(protocol_error)?;
            return super::symlink::request(channel.stream(0), channel.stream(0), first, second);
        }
        self.inner
            .symlink(first, second)
            .map_err(|err| sftp_error(err, RemoteErrorType::FileCreateDenied))
    }

    fn unlink(&self, path: &Path) -> RemoteResult<()> {
        self.inner
            .unlink(path)
            .map_err(|err| sftp_error(err, RemoteErrorType::CouldNotRemoveFile))
    }
}

impl LibSsh2Sftp {
    fn set_metadata_to_filestat(metadata: &SetMetadata) -> FileStat {
        let epoch = |time: SystemTime| {
            time.duration_since(SystemTime::UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_secs())
        };
        FileStat {
            size: None,
            uid: metadata.uid,
            gid: metadata.gid,
            perm: metadata.mode.map(u32::from),
            atime: metadata.accessed.and_then(epoch),
            mtime: metadata.modified.and_then(epoch),
        }
    }

    fn make_fsentry(&self, path: &Path, metadata: &FileStat) -> File {
        let uid = metadata.uid;
        let gid = metadata.gid;
        let mode = metadata.perm.map(UnixPex::from);
        let accessed = metadata.atime.map(|x| {
            SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(x))
                .unwrap_or(SystemTime::UNIX_EPOCH)
        });
        let modified = metadata.mtime.map(|x| {
            SystemTime::UNIX_EPOCH
                .checked_add(Duration::from_secs(x))
                .unwrap_or(SystemTime::UNIX_EPOCH)
        });
        let symlink = match metadata.file_type().is_symlink() {
            false => None,
            true => match self.inner.readlink(path) {
                Ok(p) => Some(p),
                Err(err) => {
                    error!(
                        "Failed to read link of {} (even it's supposed to be a symlink): {}",
                        path.display(),
                        err
                    );
                    None
                }
            },
        };
        let file_type = if symlink.is_some() {
            FileType::Symlink
        } else if metadata.is_dir() {
            FileType::Directory
        } else {
            FileType::File
        };
        let mut entry_metadata = Metadata::default().file_type(file_type);
        if let Some(size) = metadata.size {
            entry_metadata = entry_metadata.size(size);
        }
        if let Some(uid) = uid {
            entry_metadata = entry_metadata.uid(uid);
        }
        if let Some(gid) = gid {
            entry_metadata = entry_metadata.gid(gid);
        }
        if let Some(mode) = mode {
            entry_metadata = entry_metadata.mode(mode);
        }
        if let Some(accessed) = accessed {
            entry_metadata = entry_metadata.accessed(accessed);
        }
        if let Some(modified) = modified {
            entry_metadata = entry_metadata.modified(modified);
        }
        if let Some(symlink) = symlink {
            entry_metadata = entry_metadata.symlink(symlink);
        }
        trace!(
            "Metadata for {path}: {entry_metadata:?}",
            path = path.display()
        );
        File::new(path, entry_metadata)
    }
}

fn perform_shell_cmd<S: AsRef<str>>(session: &ssh2::Session, cmd: S) -> RemoteResult<String> {
    // Create channel
    trace!("Running command: {}", cmd.as_ref());
    let mut channel = match session.channel_session() {
        Ok(ch) => ch,
        Err(err) => {
            return Err(RemoteError::with_message(
                RemoteErrorType::ProtocolError,
                format!("Could not open channel: {err}"),
            ));
        }
    };

    // escape single quotes in command
    let cmd = cmd.as_ref().replace('\'', r#"'\''"#); // close, escape, and reopen

    // Execute command; always execute inside of sh -c to have proper shell behavior.
    // if the remote peer has fish or other non-bash shell as default, commands like
    // "cd /some/dir; somecommand" may fail.
    if let Err(err) = channel.exec(format!("sh -c '{cmd}'").as_str()) {
        return Err(RemoteError::with_message(
            RemoteErrorType::ProtocolError,
            format!("Could not execute command \"{cmd}\": {err}"),
        ));
    }
    // Read output
    let mut output: String = String::new();
    match channel.read_to_string(&mut output) {
        Ok(_) => {
            // Wait close
            let _ = channel.wait_close();
            trace!("Command output: {output}");
            Ok(output)
        }
        Err(err) => Err(RemoteError::with_message(
            RemoteErrorType::ProtocolError,
            format!("Could not read output: {err}"),
        )),
    }
}

/// connect to socket address with provided timeout.
/// If timeout is zero, don't set timeout
fn tcp_connect(
    address: &SocketAddr,
    timeout: Duration,
    bind_address: Option<&str>,
    bind_interface: Option<&str>,
) -> std::io::Result<TcpStream> {
    if bind_address.is_none() && bind_interface.is_none() {
        return if timeout.is_zero() {
            TcpStream::connect(address)
        } else {
            TcpStream::connect_timeout(address, timeout)
        };
    }

    let source_addresses = if let Some(bind_address) = bind_address {
        (bind_address, 0).to_socket_addrs()?.collect::<Vec<_>>()
    } else {
        interface::addresses(bind_interface.expect("checked above"))?
            .into_iter()
            .collect()
    };

    let mut last_error = None;
    for source_address in source_addresses
        .into_iter()
        .filter(|source| source.is_ipv4() == address.is_ipv4())
    {
        let result = (|| {
            let socket = Socket::new(
                Domain::for_address(*address),
                Type::STREAM,
                Some(Protocol::TCP),
            )?;
            socket.bind(&source_address.into())?;
            if timeout.is_zero() {
                socket.connect(&(*address).into())?;
            } else {
                socket.connect_timeout(&(*address).into(), timeout)?;
            }
            Ok::<TcpStream, std::io::Error>(socket.into())
        })();
        match result {
            Ok(stream) => return Ok(stream),
            Err(err) => last_error = Some(err),
        }
    }
    let source = bind_address.map_or_else(
        || format!("BindInterface {}", bind_interface.expect("checked above")),
        |address| format!("BindAddress {address}"),
    );
    Err(last_error.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("no {address} address family found for {source}"),
        )
    }))
}

/// Configure algorithm preferences into session
fn set_algo_prefs(
    session: &mut ssh2::Session,
    opts: &SshOpts,
    config: &Config,
) -> RemoteResult<()> {
    // Configure preferences from config
    let params = &config.params;
    trace!("Configuring algorithm preferences...");
    if let Some(compress) = params.compression {
        trace!("compression: {compress}");
        session.set_compress(compress);
    }

    // kex
    let algos = params.kex_algorithms.algorithms().join(",");
    trace!("Configuring KEX algorithms: {algos}");
    if let Err(err) = session.method_pref(ssh2::MethodType::Kex, algos.as_str()) {
        error!("Could not set KEX algorithms: {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }

    // HostKey
    let algos = params.host_key_algorithms.algorithms().join(",");
    trace!("Configuring HostKey algorithms: {algos}");
    if let Err(err) = session.method_pref(ssh2::MethodType::HostKey, algos.as_str()) {
        error!("Could not set host key algorithms: {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }

    // Public key signature algorithms
    let algos = libssh2_signature_algorithms(params.pubkey_accepted_algorithms.algorithms());
    trace!("Configuring public key signature algorithms: {algos}");
    if let Err(err) = session.method_pref(ssh2::MethodType::SignAlgo, algos.as_str()) {
        error!("Could not set public key signature algorithms: {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }

    // ciphers
    let algos = params.ciphers.algorithms().join(",");
    trace!("Configuring Crypt algorithms: {algos}");
    if let Err(err) = session.method_pref(ssh2::MethodType::CryptCs, algos.as_str()) {
        error!("Could not set crypt algorithms (client-server): {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }
    if let Err(err) = session.method_pref(ssh2::MethodType::CryptSc, algos.as_str()) {
        error!("Could not set crypt algorithms (server-client): {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }

    // MAC
    let algos = params.mac.algorithms().join(",");
    trace!("Configuring MAC algorithms: {algos}");
    if let Err(err) = session.method_pref(ssh2::MethodType::MacCs, algos.as_str()) {
        error!("Could not set MAC algorithms (client-server): {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }
    if let Err(err) = session.method_pref(ssh2::MethodType::MacSc, algos.as_str()) {
        error!("Could not set MAC algorithms (server-client): {err}");
        return Err(RemoteError::with_source(
            RemoteErrorType::ProtocolError,
            err,
        ));
    }

    // -- configure algos from opts
    for method in opts.methods.iter() {
        let algos = method.prefs();
        trace!("Configuring {:?} algorithm: {}", method.method_type, algos);
        if let Err(err) = session.method_pref(method.method_type.into(), algos.as_str()) {
            error!("Could not set {:?} algorithms: {}", method.method_type, err);
            return Err(RemoteError::with_source(
                RemoteErrorType::ProtocolError,
                err,
            ));
        }
    }
    Ok(())
}

/// Convert OpenSSH certificate algorithm names to libssh2 RSA signature names.
fn libssh2_signature_algorithms(configured_algorithms: &[String]) -> String {
    let mut algorithms = Vec::with_capacity(configured_algorithms.len());

    for configured_algorithm in configured_algorithms {
        let algorithm = match configured_algorithm.as_str() {
            "rsa-sha2-512-cert-v01@openssh.com" => "rsa-sha2-512",
            "rsa-sha2-256-cert-v01@openssh.com" => "rsa-sha2-256",
            "ssh-rsa-cert-v01@openssh.com" => "ssh-rsa",
            algorithm => algorithm,
        };
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }

    algorithms.join(",")
}

/// Authenticate on session with ssh agent
fn session_auth_with_agent(
    session: &mut ssh2::Session,
    username: &str,
    ssh_agent_config: &SshAgentIdentity,
    accepted_algorithms: &[String],
) -> RemoteResult<()> {
    let mut agent = session
        .agent()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;

    agent
        .connect()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;

    agent
        .list_identities()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?;

    let mut connection_result = Err(RemoteError::new(RemoteErrorType::AuthenticationFailed));

    for identity in agent
        .identities()
        .map_err(|err| RemoteError::with_source(RemoteErrorType::ConnectionError, err))?
    {
        if !public_key_blob_is_accepted(identity.blob(), accepted_algorithms) {
            debug!("Skipping SSH agent identity excluded by PubkeyAcceptedAlgorithms");
            continue;
        }
        if ssh_agent_config.pubkey_matches(identity.blob()) {
            debug!("Trying to authenticate with ssh agent with key: {identity:?}");
        } else {
            continue;
        }
        match agent.userauth(username, &identity) {
            Ok(()) => {
                connection_result = Ok(());
                debug!("Authenticated with ssh agent with key: {identity:?}");
                break;
            }
            Err(err) => {
                debug!("SSH agent auth failed: {err}");
                connection_result = Err(RemoteError::with_source(
                    RemoteErrorType::AuthenticationFailed,
                    err,
                ));
            }
        }
    }

    if let Err(err) = agent.disconnect() {
        warn!("Could not disconnect from ssh agent: {err}");
    }

    connection_result
}

/// Authenticate on session with private key
fn session_auth_with_rsakey(
    session: &mut ssh2::Session,
    username: &str,
    private_key: &Path,
    certificate: Option<&Path>,
    password: Option<&str>,
    accepted_algorithms: &[String],
) -> RemoteResult<()> {
    if let Some(certificate) = certificate {
        let certificate_algorithm = ssh_key::Certificate::read_file(certificate)
            .map(|certificate| certificate.algorithm().to_certificate_type())
            .map_err(|err| {
                RemoteError::with_message(
                    RemoteErrorType::AuthenticationFailed,
                    format!(
                        "could not inspect certificate at '{}': {err}",
                        certificate.display()
                    ),
                )
            })?;
        if !public_key_blob_algorithm_is_accepted(&certificate_algorithm, accepted_algorithms) {
            return Err(RemoteError::with_message(
                RemoteErrorType::AuthenticationFailed,
                format!(
                    "certificate algorithm {certificate_algorithm} is not accepted by SSH config"
                ),
            ));
        }
    } else {
        let private_key_algorithm = private_key_algorithm(private_key, password)?;
        if !pubkey_algorithm_is_accepted(&private_key_algorithm, accepted_algorithms) {
            return Err(RemoteError::with_message(
                RemoteErrorType::AuthenticationFailed,
                format!(
                    "private key algorithm {private_key_algorithm} is not accepted by SSH config"
                ),
            ));
        }
    }

    debug!("Authenticating with username '{username}' and RSA key");
    trace!(
        "Trying to authenticate with RSA key at '{}'",
        private_key.display()
    );
    session
        .userauth_pubkey_file(username, certificate, private_key, password)
        .map(|()| debug!("Authenticated with key at '{}'", private_key.display()))
        .map_err(|err| {
            error!("Authentication failed: {err}");
            RemoteError::with_source(RemoteErrorType::AuthenticationFailed, err)
        })
}

/// Authenticate on session with the provided [`Authentication`] method.
fn session_auth(
    session: &mut ssh2::Session,
    opts: &SshOpts,
    ssh_config: &Config,
    authentication: Authentication,
) -> RemoteResult<()> {
    match authentication {
        Authentication::RsaKey {
            private_key,
            certificate,
        } => session_auth_with_rsakey(
            session,
            &ssh_config.username,
            private_key.as_path(),
            certificate.as_deref(),
            opts.password.as_deref(),
            ssh_config.params.pubkey_accepted_algorithms.algorithms(),
        ),
        Authentication::Password(password) => {
            session_auth_with_password(session, &ssh_config.username, &password)
        }
    }
}

/// Read the algorithm from an OpenSSH or PEM private key.
fn private_key_algorithm(
    private_key: &Path,
    password: Option<&str>,
) -> RemoteResult<ssh_key::Algorithm> {
    if let Ok(key) = ssh_key::PrivateKey::read_openssh_file(private_key) {
        return Ok(key.algorithm());
    }

    let pem = std::fs::read(private_key).map_err(|err| {
        RemoteError::with_message(
            RemoteErrorType::AuthenticationFailed,
            format!(
                "could not read private key at '{}': {err}",
                private_key.display()
            ),
        )
    })?;
    let key = password
        .and_then(|password| {
            openssl::pkey::PKey::private_key_from_pem_passphrase(&pem, password.as_bytes()).ok()
        })
        .or_else(|| openssl::pkey::PKey::private_key_from_pem(&pem).ok())
        .ok_or_else(|| {
            RemoteError::with_message(
                RemoteErrorType::AuthenticationFailed,
                format!(
                    "could not inspect private key at '{}' for PubkeyAcceptedAlgorithms",
                    private_key.display()
                ),
            )
        })?;

    openssl_key_algorithm(&key).ok_or_else(|| {
        RemoteError::with_message(
            RemoteErrorType::AuthenticationFailed,
            format!(
                "private key at '{}' uses an unsupported algorithm",
                private_key.display()
            ),
        )
    })
}

/// Convert an OpenSSL private key identifier to its SSH algorithm.
fn openssl_key_algorithm(
    key: &openssl::pkey::PKey<openssl::pkey::Private>,
) -> Option<ssh_key::Algorithm> {
    use openssl::pkey::Id;
    use ssh_key::{Algorithm, EcdsaCurve};

    match key.id() {
        Id::RSA | Id::RSA_PSS => Some(Algorithm::Rsa { hash: None }),
        Id::DSA => Some(Algorithm::Dsa),
        Id::ED25519 => Some(Algorithm::Ed25519),
        Id::EC => {
            let curve = match key.ec_key().ok()?.group().curve_name()? {
                openssl::nid::Nid::X9_62_PRIME256V1 => EcdsaCurve::NistP256,
                openssl::nid::Nid::SECP384R1 => EcdsaCurve::NistP384,
                openssl::nid::Nid::SECP521R1 => EcdsaCurve::NistP521,
                _ => return None,
            };
            Some(Algorithm::Ecdsa { curve })
        }
        _ => None,
    }
}

/// Return whether a public key algorithm is allowed by the configured list.
fn pubkey_algorithm_is_accepted(
    key_algorithm: &ssh_key::Algorithm,
    accepted_algorithms: &[String],
) -> bool {
    if matches!(key_algorithm, ssh_key::Algorithm::Rsa { .. }) {
        accepted_algorithms.iter().any(|algorithm| {
            matches!(
                algorithm.as_str(),
                "rsa-sha2-512" | "rsa-sha2-256" | "ssh-rsa"
            )
        })
    } else {
        accepted_algorithms
            .iter()
            .any(|algorithm| algorithm == key_algorithm.as_ref())
    }
}

/// Return whether the exact algorithm named by an SSH public key blob is accepted.
fn public_key_blob_is_accepted(blob: &[u8], accepted_algorithms: &[String]) -> bool {
    let Some(name_length) = blob.get(..4) else {
        return false;
    };
    let name_length = u32::from_be_bytes(
        name_length
            .try_into()
            .expect("the public key algorithm length is four bytes"),
    ) as usize;
    let Some(name_end) = 4_usize.checked_add(name_length) else {
        return false;
    };
    let Some(name) = blob.get(4..name_end) else {
        return false;
    };
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };

    public_key_blob_algorithm_is_accepted(name, accepted_algorithms)
}

/// Return whether a public key blob algorithm is allowed by the configured list.
fn public_key_blob_algorithm_is_accepted(
    key_algorithm: &str,
    accepted_algorithms: &[String],
) -> bool {
    const RSA_ALGORITHMS: [&str; 3] = ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"];
    const RSA_CERTIFICATE_ALGORITHMS: [&str; 3] = [
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
    ];

    let equivalent_algorithms = if RSA_ALGORITHMS.contains(&key_algorithm) {
        &RSA_ALGORITHMS
    } else if RSA_CERTIFICATE_ALGORITHMS.contains(&key_algorithm) {
        &RSA_CERTIFICATE_ALGORITHMS
    } else {
        return accepted_algorithms
            .iter()
            .any(|algorithm| algorithm == key_algorithm);
    };

    accepted_algorithms
        .iter()
        .any(|algorithm| equivalent_algorithms.contains(&algorithm.as_str()))
}

/// Authenticate on session with username and password
fn session_auth_with_password(
    session: &mut ssh2::Session,
    username: &str,
    password: &str,
) -> RemoteResult<()> {
    // Username / password
    debug!("Authenticating with username '{username}' and password");
    if let Err(err) = session.userauth_password(username, password) {
        error!("Authentication failed: {err}");
        Err(RemoteError::with_source(
            RemoteErrorType::AuthenticationFailed,
            err,
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod test {

    use ssh2_config::ParseRule;
    use tempfile::NamedTempFile;

    use super::*;
    use crate::mock::ssh as ssh_mock;

    #[test]
    fn should_build_readdir_entry_paths_with_forward_slashes() {
        for (dir, name, expected) in [
            (r"/srv\data", "files", Some("/srv/data/files")),
            ("/srv", ".", None),
            ("/srv", "..", None),
        ] {
            assert_eq!(
                readdir_entry_path(Path::new(dir), Path::new(name), true)
                    .as_deref()
                    .and_then(Path::to_str),
                expected,
                "readdir_entry_path({dir:?}, {name:?}, true)"
            );
        }
    }

    #[test]
    fn should_filter_non_rsa_pubkey_algorithms() {
        let rsa_only = vec!["rsa-sha2-256".to_string()];
        let ed25519_only = vec!["ssh-ed25519".to_string()];

        assert!(!pubkey_algorithm_is_accepted(
            &ssh_key::Algorithm::Ed25519,
            &rsa_only,
        ));
        assert!(pubkey_algorithm_is_accepted(
            &ssh_key::Algorithm::Ed25519,
            &ed25519_only,
        ));
        assert!(pubkey_algorithm_is_accepted(
            &ssh_key::Algorithm::Rsa { hash: None },
            &rsa_only,
        ));
    }

    #[test]
    fn should_distinguish_plain_and_certificate_pubkey_algorithms() {
        let ed25519_only = vec!["ssh-ed25519".to_string()];
        let ed25519_certificate_only = vec!["ssh-ed25519-cert-v01@openssh.com".to_string()];
        let rsa_only = vec!["rsa-sha2-256".to_string()];
        let rsa_certificate_only = vec!["rsa-sha2-256-cert-v01@openssh.com".to_string()];

        assert!(!public_key_blob_algorithm_is_accepted(
            "ssh-ed25519-cert-v01@openssh.com",
            &ed25519_only,
        ));
        assert!(!public_key_blob_algorithm_is_accepted(
            "ssh-ed25519",
            &ed25519_certificate_only,
        ));
        assert!(!public_key_blob_algorithm_is_accepted(
            "ssh-rsa-cert-v01@openssh.com",
            &rsa_only,
        ));
        assert!(!public_key_blob_algorithm_is_accepted(
            "ssh-rsa",
            &rsa_certificate_only,
        ));
        assert!(public_key_blob_algorithm_is_accepted(
            "ssh-rsa-cert-v01@openssh.com",
            &rsa_certificate_only,
        ));
    }

    #[test]
    fn should_normalize_rsa_certificate_signature_algorithms() {
        let configured = vec![
            "ssh-ed25519-cert-v01@openssh.com".to_string(),
            "rsa-sha2-512-cert-v01@openssh.com".to_string(),
            "rsa-sha2-256-cert-v01@openssh.com".to_string(),
            "ssh-rsa-cert-v01@openssh.com".to_string(),
        ];

        assert_eq!(
            libssh2_signature_algorithms(&configured),
            "ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-256,ssh-rsa"
        );
    }

    #[test]
    fn should_inspect_legacy_pem_private_key_algorithm() {
        let rsa = openssl::rsa::Rsa::generate(2048).expect("failed to generate RSA key");
        let pem = rsa
            .private_key_to_pem()
            .expect("failed to encode RSA key as PEM");
        let mut key_file = NamedTempFile::new().expect("failed to create private key file");
        key_file
            .write_all(&pem)
            .expect("failed to write PEM private key");

        let algorithm = private_key_algorithm(key_file.path(), None)
            .expect("failed to inspect legacy PEM private key");
        assert!(matches!(algorithm, ssh_key::Algorithm::Rsa { .. }));
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_connect_with_identity_file_from_ssh_config() {
        let container = crate::ssh::container::OpensshServer::start();
        let key_file = ssh_mock::create_key_file();
        let config_file =
            ssh_mock::create_ssh_config_with_identity(container.port(), key_file.path());
        let opts =
            SshOpts::new("sftp").config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS);

        let session = LibSsh2Session::connect(&opts)
            .expect("failed to authenticate with IdentityFile from SSH config");
        assert!(
            session
                .authenticated()
                .expect("failed to query session state")
        );
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_connect_with_certificate_file_from_ssh_config() {
        let (key_file, certificate_file) = ssh_mock::create_certificate_key_files();
        let container = crate::ssh::container::OpensshServer::start_with_public_key(
            ssh_mock::MOCK_CERTIFICATE_AUTHORITY,
        );
        let config_file = ssh_mock::create_ssh_config_with_certificate(
            container.port(),
            key_file.path(),
            certificate_file.path(),
        );
        let opts =
            SshOpts::new("sftp").config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS);

        let session = LibSsh2Session::connect(&opts)
            .expect("failed to authenticate with CertificateFile from SSH config");
        assert!(
            session
                .authenticated()
                .expect("failed to query session state")
        );
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_disable_public_key_authentication_from_ssh_config() {
        let container = crate::ssh::container::OpensshServer::start();
        let key_file = ssh_mock::create_key_file();
        let config_file = ssh_mock::create_ssh_config_with_identity_and_pubkey_authentication(
            container.port(),
            key_file.path(),
            false,
        );
        let opts =
            SshOpts::new("sftp").config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS);

        assert!(LibSsh2Session::connect(&opts).is_err());

        let opts = SshOpts::new("sftp")
            .config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS)
            .password("password");
        let session =
            LibSsh2Session::connect(&opts).expect("password authentication should remain enabled");
        assert!(
            session
                .authenticated()
                .expect("failed to query session state")
        );
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_try_each_identity_file_from_ssh_config() {
        let container = crate::ssh::container::OpensshServer::start();
        let key_file = ssh_mock::create_key_file();
        let missing_key = key_file.path().with_extension("missing");
        assert!(!missing_key.exists());
        let mut config_file = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            config_file,
            "Host sftp\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    IdentityFile {missing}\n    IdentityFile {valid}",
            port = container.port(),
            missing = missing_key.display(),
            valid = key_file.path().display(),
        )
        .expect("failed to write SSH config");
        let opts =
            SshOpts::new("sftp").config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS);

        let session = LibSsh2Session::connect(&opts)
            .expect("failed to fall back to the second configured IdentityFile");
        assert!(
            session
                .authenticated()
                .expect("failed to query session state")
        );
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_apply_pubkey_accepted_algorithms_from_ssh_config() {
        let container = crate::ssh::container::OpensshServer::start();
        let key_file = ssh_mock::create_key_file();
        let legacy_config = ssh_mock::create_ssh_config_with_identity_and_pubkey_algorithms(
            container.port(),
            key_file.path(),
            "ssh-rsa",
        );
        let opts =
            SshOpts::new("sftp").config_file(legacy_config.path(), ParseRule::ALLOW_UNKNOWN_FIELDS);
        assert!(LibSsh2Session::connect(&opts).is_err());

        let modern_config = ssh_mock::create_ssh_config_with_identity_and_pubkey_algorithms(
            container.port(),
            key_file.path(),
            "rsa-sha2-256",
        );
        let opts =
            SshOpts::new("sftp").config_file(modern_config.path(), ParseRule::ALLOW_UNKNOWN_FIELDS);
        let session = LibSsh2Session::connect(&opts)
            .expect("failed to authenticate with the accepted RSA SHA-2 algorithm");
        assert!(
            session
                .authenticated()
                .expect("failed to query session state")
        );
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_connect_to_ssh_server_auth_user_password() {
        use crate::ssh::container::OpensshServer;

        let container = OpensshServer::start();
        let port = container.port();

        crate::mock::logger();
        let config_file = ssh_mock::create_ssh_config(port);
        let opts = SshOpts::new("sftp")
            .config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS)
            .password("password");

        if let Err(err) = LibSsh2Session::connect(&opts) {
            panic!("Could not connect to server: {err}");
        }
        let session = LibSsh2Session::connect(&opts).unwrap();
        assert!(session.authenticated().unwrap());

        drop(container);
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_connect_to_ssh_server_auth_key() {
        use crate::ssh::container::OpensshServer;

        let container = OpensshServer::start();
        let port = container.port();

        crate::mock::logger();
        let config_file = ssh_mock::create_ssh_config(port);
        let opts = SshOpts::new("sftp")
            .config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS)
            .key_storage(Box::new(ssh_mock::MockSshKeyStorage::default()));
        let session = LibSsh2Session::connect(&opts).unwrap();
        assert!(session.authenticated().unwrap());
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_connect_through_proxy_jump() {
        use crate::ssh::container::ProxyJumpServers;

        let servers = ProxyJumpServers::start();
        let config_file = ssh_mock::create_ssh_config_with_proxy_jump(
            &servers.target_host,
            2222,
            servers.first_jump.port(),
            &servers.second_jump_host,
        );
        let opts = SshOpts::new("target")
            .config_file(config_file.path(), ParseRule::ALLOW_UNKNOWN_FIELDS)
            .password("password");

        let session = LibSsh2Session::connect(&opts).expect("failed to connect through ProxyJump");
        assert!(
            session
                .authenticated()
                .expect("failed to query session state")
        );
        assert_eq!(session.server_keepalives.len(), 2);
        assert_eq!(
            session.cmd("pwd").expect("command through proxy failed").0,
            0
        );
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]

    fn should_perform_shell_command_on_server() {
        crate::mock::logger();
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();

        let opts = SshOpts::new("127.0.0.1")
            .port(port)
            .username("sftp")
            .password("password");
        let session = LibSsh2Session::connect(&opts).unwrap();
        assert!(session.authenticated().unwrap());
        // run commands
        assert!(session.cmd("pwd").is_ok());
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]

    fn should_perform_shell_command_on_server_and_return_exit_code() {
        crate::mock::logger();
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();

        let opts = SshOpts::new("127.0.0.1")
            .port(port)
            .username("sftp")
            .password("password");
        let session = LibSsh2Session::connect(&opts).unwrap();
        assert!(session.authenticated().unwrap());
        // run commands
        assert_eq!(
            session.cmd("cd \"/tmp\"; pwd").ok().unwrap(),
            (0, String::from("/tmp\n"))
        );
        assert_eq!(session.cmd("cd \"/tmp\"; pippopluto").ok().unwrap().0, 127);
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_fail_authentication() {
        crate::mock::logger();
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();

        let opts = SshOpts::new("127.0.0.1")
            .port(port)
            .username("sftp")
            .password("ippopotamo");
        assert!(LibSsh2Session::connect(&opts).is_err());
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_apply_configured_bind_address() {
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();
        let mut valid_config = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            valid_config,
            "Host bound\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    BindAddress 127.0.0.1"
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("bound")
            .config_file(valid_config.path(), ParseRule::STRICT)
            .password("password");
        let session = LibSsh2Session::connect(&opts)
            .expect("failed to connect with an available bind address");
        session.disconnect().expect("failed to disconnect");

        let mut invalid_config = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            invalid_config,
            "Host bound\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    BindAddress 192.0.2.1"
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("bound")
            .config_file(invalid_config.path(), ParseRule::STRICT)
            .password("password");
        assert!(LibSsh2Session::connect(&opts).is_err());

        let mut precedence_config = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            precedence_config,
            "Host bound\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    BindAddress 127.0.0.1\n    BindInterface remotefs-ssh-missing-interface"
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("bound")
            .config_file(precedence_config.path(), ParseRule::STRICT)
            .password("password");
        let session = LibSsh2Session::connect(&opts)
            .expect("BindAddress should take precedence over BindInterface");
        session.disconnect().expect("failed to disconnect");
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_apply_configured_bind_interface() {
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();
        let interface = ssh_mock::ipv4_loopback_interface();
        let mut valid_config = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            valid_config,
            "Host bound\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    BindInterface {interface}"
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("bound")
            .config_file(valid_config.path(), ParseRule::STRICT)
            .password("password");
        let session = LibSsh2Session::connect(&opts)
            .expect("failed to connect through the configured interface");
        session.disconnect().expect("failed to disconnect");

        let mut invalid_config = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            invalid_config,
            "Host bound\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    BindInterface remotefs-ssh-missing-interface"
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("bound")
            .config_file(invalid_config.path(), ParseRule::STRICT)
            .password("password");
        assert!(LibSsh2Session::connect(&opts).is_err());
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_apply_configured_tcp_keep_alive() {
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();
        for (configured, expected) in [("yes", true), ("no", false)] {
            let mut config_file = NamedTempFile::new().expect("failed to create SSH config");
            writeln!(
                config_file,
                "Host keepalive\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    TCPKeepAlive {configured}"
            )
            .expect("failed to write SSH config");
            let opts = SshOpts::new("keepalive")
                .config_file(config_file.path(), ParseRule::STRICT)
                .password("password");
            let session = LibSsh2Session::connect(&opts).expect("failed to connect");

            assert_eq!(
                crate::ssh::backend::socket::keepalive(&*session.session())
                    .expect("failed to read SO_KEEPALIVE"),
                expected
            );
            session.disconnect().expect("failed to disconnect");
        }

        let opts = SshOpts::new("127.0.0.1")
            .port(port)
            .username("sftp")
            .password("password");
        let session = LibSsh2Session::connect(&opts).expect("failed to connect");
        assert!(
            crate::ssh::backend::socket::keepalive(&*session.session())
                .expect("failed to read default SO_KEEPALIVE")
        );
        session.disconnect().expect("failed to disconnect");
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_apply_configured_server_alive_interval() {
        let container = crate::ssh::container::OpensshServer::start();
        let port = container.port();
        for (interval, enabled) in [(2, true), (0, false)] {
            let mut config_file = NamedTempFile::new().expect("failed to create SSH config");
            writeln!(
                config_file,
                "Host keepalive\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    ServerAliveInterval {interval}"
            )
            .expect("failed to write SSH config");
            let opts = SshOpts::new("keepalive")
                .config_file(config_file.path(), ParseRule::STRICT)
                .password("password");
            let session = LibSsh2Session::connect(&opts).expect("failed to connect");

            assert_eq!(!session.server_keepalives.is_empty(), enabled);
            session.disconnect().expect("failed to disconnect");
        }
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    fn should_apply_configured_remote_forward() {
        crate::mock::logger();
        let container = crate::ssh::container::OpensshServer::start_with_tcp_forwarding();
        let (destination_port, destination) = ssh_mock::start_tcp_echo_server();
        let (dynamic_destination_port, dynamic_destination) = ssh_mock::start_tcp_echo_server();
        let remote_port = 43001;
        let mut config_file = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            config_file,
            "Host forwarded\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    RemoteForward 127.0.0.1:{remote_port} 127.0.0.1:{destination_port}\n    RemoteForward 0",
            port = container.port(),
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("forwarded")
            .config_file(config_file.path(), ParseRule::STRICT)
            .password("password");
        let session = LibSsh2Session::connect(&opts).expect("failed to connect");
        let dynamic_port = *session
            .remote_forward_ports()
            .get(1)
            .expect("dynamic RemoteForward did not report its assigned port");

        let (status, output) = session
            .cmd(format!("printf ping | nc -w 5 127.0.0.1 {remote_port}"))
            .expect("failed to use configured remote forward");
        assert_eq!(status, 0, "remote forwarding command failed: {output}");
        assert_eq!(output, "pong\n");
        destination.join().expect("TCP echo server panicked");

        let (status, output) = session
            .cmd(ssh_mock::socks5_test_command(
                dynamic_port,
                dynamic_destination_port,
            ))
            .expect("failed to use dynamic RemoteForward");
        assert_eq!(status, 0, "dynamic forwarding command failed: {output}");
        assert_eq!(output, "pong\n");
        dynamic_destination
            .join()
            .expect("dynamic TCP echo server panicked");
    }

    #[test]
    #[cfg_attr(
        not(feature = "with-containers"),
        ignore = "needs Docker, run with --features with-containers"
    )]
    #[cfg(unix)]
    fn should_apply_remote_forward_to_unix_socket() {
        let container = crate::ssh::container::OpensshServer::start_with_tcp_forwarding();
        let (_directory, destination_path, destination) = ssh_mock::start_unix_echo_server();
        let remote_port = 43201;
        let mut config_file = NamedTempFile::new().expect("failed to create SSH config");
        writeln!(
            config_file,
            "Host forwarded\n    HostName 127.0.0.1\n    Port {port}\n    User sftp\n    RemoteForward 127.0.0.1:{remote_port} {destination}",
            port = container.port(),
            destination = destination_path.display(),
        )
        .expect("failed to write SSH config");
        let opts = SshOpts::new("forwarded")
            .config_file(config_file.path(), ParseRule::STRICT)
            .password("password");
        let session = LibSsh2Session::connect(&opts).expect("failed to connect");

        let (status, output) = session
            .cmd(format!("printf ping | nc -w 5 127.0.0.1 {remote_port}"))
            .expect("failed to use Unix destination RemoteForward");
        assert_eq!(status, 0, "remote forwarding command failed: {output}");
        assert_eq!(output, "pong\n");
        destination.join().expect("Unix echo server panicked");
    }

    #[test]
    fn test_filetransfer_sftp_bad_server() {
        crate::mock::logger();
        let opts = SshOpts::new("myverybad.verybad.server")
            .port(10022)
            .username("sftp")
            .password("ippopotamo");
        assert!(LibSsh2Session::connect(&opts).is_err());
    }
}
