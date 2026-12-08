//! ## SSH
//!
//! implements the file transfer for SSH based protocols: SFTP and SCP

// -- ext
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

// -- modules
mod backend;
mod config;
#[cfg(test)]
mod container;
mod key_method;
#[cfg(feature = "russh")]
mod russh_scp;
#[cfg(feature = "russh")]
mod russh_sftp;
mod scp;
mod sftp;
mod stream;
#[cfg(test)]
mod symlink_tests;

pub use ssh2_config::ParseRule;

#[cfg(feature = "libssh2")]
#[cfg_attr(docsrs, doc(cfg(feature = "libssh2")))]
pub use self::backend::LibSsh2Session;
#[cfg(feature = "libssh")]
#[cfg_attr(docsrs, doc(cfg(feature = "libssh")))]
pub use self::backend::LibSshSession;
pub use self::backend::SshSession;
#[cfg(feature = "russh")]
#[cfg_attr(docsrs, doc(cfg(feature = "russh")))]
pub use self::backend::{NoCheckServerKey, RusshSession};
pub use self::key_method::{KeyMethod, MethodType};
#[cfg(feature = "russh")]
#[cfg_attr(docsrs, doc(cfg(feature = "russh")))]
pub use self::russh_scp::{BlockingRusshScpFs, RusshScpFs};
#[cfg(feature = "russh")]
#[cfg_attr(docsrs, doc(cfg(feature = "russh")))]
pub use self::russh_sftp::{BlockingRusshSftpFs, RusshSftpFs};
pub use self::scp::{SCP_CAPABILITIES, ScpFs};
pub use self::sftp::{SFTP_CAPABILITIES, SftpFs};

// -- Ssh key storage

/// This trait must be implemented in order to use ssh keys for authentication for sftp/scp.
pub trait SshKeyStorage: Send + Sync {
    /// Return RSA key path from host and username
    fn resolve(&self, host: &str, username: &str) -> Option<PathBuf>;
}

// -- ssh options

/// Ssh agent identity
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAgentIdentity {
    /// Try all identities
    All,
    /// Use a specific identity
    Pubkey(Vec<u8>),
}

impl From<Vec<u8>> for SshAgentIdentity {
    fn from(v: Vec<u8>) -> Self {
        SshAgentIdentity::Pubkey(v)
    }
}

impl From<&[u8]> for SshAgentIdentity {
    fn from(v: &[u8]) -> Self {
        SshAgentIdentity::Pubkey(v.to_vec())
    }
}

impl SshAgentIdentity {
    /// Check if the provided public key matches the identity
    ///
    /// If [`SshAgentIdentity::All`] is provided, this method will always return `true`
    pub(crate) fn pubkey_matches(&self, blob: &[u8]) -> bool {
        match self {
            SshAgentIdentity::All => true,
            SshAgentIdentity::Pubkey(v) => v == blob,
        }
    }
}

/// Operand order used by an SFTP v3 server for symlink creation.
///
/// # Examples
///
/// ```
/// use remotefs_ssh::{SftpSymlinkOrder, SshOpts};
/// let opts = SshOpts::new("files.example.org").sftp_symlink_order(SftpSymlinkOrder::LinkFirst);
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SftpSymlinkOrder {
    /// SFTP v3 draft order, used by the libssh server.
    LinkFirst,
    /// OpenSSH order, also used by compatible subsystems.
    TargetFirst,
}

impl SftpSymlinkOrder {
    fn from_banner(banner: &[u8], fallback: Self) -> Self {
        let software = banner
            .splitn(3, |&byte| byte == b'-')
            .nth(2)
            .unwrap_or_default();
        if software.starts_with(b"libssh_") {
            Self::LinkFirst
        } else if software.starts_with(b"OpenSSH_") {
            Self::TargetFirst
        } else {
            fallback
        }
    }

    fn operands<'a>(self, link: &'a Path, target: &'a Path) -> (&'a Path, &'a Path) {
        match self {
            Self::LinkFirst => (link, target),
            Self::TargetFirst => (target, link),
        }
    }
}

/// Ssh options;
/// used to build and configure SCP/SFTP client.
///
/// ### Conflict resolution
///
/// You may specify some options that can be in conflict (e.g. `port` and `Port` parameter in ssh configuration).
/// In these cases, the resolution is performed in this order (from highest, to lower priority):
///
/// 1. [`SshOpts`] attribute (e.g. `port` or `username`)
/// 2. Ssh configuration
///
/// This applies also to ciphers and key exchange methods.
///
pub struct SshOpts {
    sftp_symlink_order: Option<SftpSymlinkOrder>,
    /// hostname of the remote ssh server
    host: String,
    /// Port of the remote ssh server
    port: Option<u16>,
    /// Username to authenticate with
    username: Option<String>,
    /// Password to authenticate or to decrypt RSA key
    password: Option<String>,
    /// Connection timeout (default 30 seconds)
    connection_timeout: Option<Duration>,
    /// SSH configuration file. If provided will be parsed on connect.
    config_file: Option<PathBuf>,
    /// Key storage
    key_storage: Option<Box<dyn SshKeyStorage>>,
    /// Preferred key exchange methods.
    methods: Vec<KeyMethod>,
    /// Ssh config parser ruleset
    parse_rules: ParseRule,
    /// Home directory used by the ssh config parser. If `None`, the parser resolves it itself.
    home_dir: Option<PathBuf>,
    /// Ssh agent configuration for authentication
    ssh_agent_identity: Option<SshAgentIdentity>,
}

impl fmt::Debug for SshOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshOpts")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("connection_timeout", &self.connection_timeout)
            .field("config_file", &self.config_file)
            .field("methods", &self.methods)
            .finish_non_exhaustive()
    }
}

impl SshOpts {
    /// Initialize [`SshOpts`].
    /// You must define the host you want to connect to.
    /// Host may be resolved by ssh configuration, if specified.
    ///
    /// Other options can be specified with other constructors.
    pub fn new<S: AsRef<str>>(host: S) -> Self {
        Self {
            sftp_symlink_order: None,
            host: host.as_ref().to_string(),
            port: None,
            username: None,
            password: None,
            connection_timeout: None,
            config_file: None,
            key_storage: None,
            methods: Vec::default(),
            parse_rules: ParseRule::STRICT,
            home_dir: None,
            ssh_agent_identity: None,
        }
    }

    /// Sets the operand order for the server's SFTP symlink operation.
    ///
    /// Use this when the SFTP subsystem differs from the SSH software named in the banner.
    /// By default OpenSSH uses target-first and libssh uses link-first. For unknown banners,
    /// the libssh2 and russh clients use target-first and the libssh client uses link-first.
    /// With an explicit order, the libssh client opens an additional SFTP channel for symlink creation.
    ///
    /// # Examples
    ///
    /// ```
    /// use remotefs_ssh::{SftpSymlinkOrder, SshOpts};
    /// let opts = SshOpts::new("files.example.org").sftp_symlink_order(SftpSymlinkOrder::LinkFirst);
    /// ```
    pub fn sftp_symlink_order(mut self, order: SftpSymlinkOrder) -> Self {
        self.sftp_symlink_order = Some(order);
        self
    }

    #[cfg(any(feature = "russh", feature = "libssh2", test))]
    fn symlink_order(&self, detected: SftpSymlinkOrder) -> SftpSymlinkOrder {
        self.sftp_symlink_order.unwrap_or(detected)
    }

    /// Specify the port the remote server is listening to.
    /// This option will override an eventual port specified for the current host in the ssh configuration
    pub fn port(mut self, port: u16) -> Self {
        self.port = Some(port);
        self
    }

    /// Set username to log in as
    /// This option will override an eventual username specified for the current host in the ssh configuration
    pub fn username<S: AsRef<str>>(mut self, username: S) -> Self {
        self.username = Some(username.as_ref().to_string());
        self
    }

    /// Set password to authenticate with
    pub fn password<S: AsRef<str>>(mut self, password: S) -> Self {
        self.password = Some(password.as_ref().to_string());
        self
    }

    /// Set connection timeout.
    ///
    /// A zero duration disables the connection timeout.
    ///
    /// This option will override an eventual connection timeout specified for the current host in the ssh configuration
    pub fn connection_timeout(mut self, timeout: Duration) -> Self {
        self.connection_timeout = Some(timeout);
        self
    }

    /// Set configuration for ssh agent
    ///
    /// If `None` the ssh agent will be disabled
    ///
    /// If `Some(SshAgentIdentity::All)` all identities will be tried
    /// Otherwise the provided public key will be used
    pub fn ssh_agent_identity(mut self, ssh_agent_identity: Option<SshAgentIdentity>) -> Self {
        self.ssh_agent_identity = ssh_agent_identity;
        self
    }

    /// Set SSH configuration file to read
    ///
    /// User and system SSH configuration files are not loaded implicitly. Call this method to
    /// apply SSH configuration from the provided file.
    ///
    /// The supported options, depending on the selected backend and platform, are:
    ///
    /// - AddKeysToAgent, except `ask`, which never adds the key
    /// - BindAddress
    /// - BindInterface
    /// - CASignatureAlgorithms
    /// - CertificateFile
    /// - Ciphers
    /// - Compression
    /// - ConnectionAttempts
    /// - ConnectTimeout
    /// - ForwardAgent, except a socket path, which disables forwarding
    /// - Host block
    /// - HostKeyAlgorithms
    /// - HostName
    /// - IdentityFile
    /// - IgnoreUnknown
    /// - KexAlgorithms
    /// - MACs
    /// - Match block, matching the user set with [`SshOpts::username`]; blocks with the `exec`,
    ///   `localnetwork`, `tagged`, `command`, `version` or `sessiontype` criteria never apply
    /// - Port
    /// - ProxyJump
    /// - PubkeyAcceptedAlgorithms
    /// - PubkeyAuthentication
    /// - RemoteForward
    /// - ServerAliveInterval
    /// - TCPKeepAlive
    /// - User
    pub fn config_file<P: AsRef<Path>>(mut self, p: P, rules: ParseRule) -> Self {
        self.config_file = Some(p.as_ref().to_path_buf());
        self.parse_rules = rules;
        self
    }

    /// Set the home directory used to parse the SSH configuration file
    ///
    /// The home directory is used to expand `~` and to resolve relative `Include` paths
    /// against `<home>/.ssh`. If this method is not called, the home directory of the
    /// current user is used.
    ///
    /// This option has an effect only if a configuration file is set with [`SshOpts::config_file`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    ///
    /// use remotefs_ssh::{SshConfigParseRule, SshOpts};
    ///
    /// let opts = SshOpts::new("my-server")
    ///     .config_file(Path::new("/home/alice/.ssh/config"), SshConfigParseRule::STRICT)
    ///     .home_dir(Path::new("/home/alice"));
    /// ```
    pub fn home_dir<P: AsRef<Path>>(mut self, p: P) -> Self {
        self.home_dir = Some(p.as_ref().to_path_buf());
        self
    }

    /// Set key storage to read RSA keys from
    pub fn key_storage(mut self, storage: Box<dyn SshKeyStorage>) -> Self {
        self.key_storage = Some(storage);
        self
    }

    /// Add key method to ssh options
    pub fn method(mut self, method: KeyMethod) -> Self {
        self.methods.push(method);
        self
    }
}

#[cfg(feature = "libssh")]
impl From<SshOpts> for SftpFs<LibSshSession> {
    fn from(opts: SshOpts) -> Self {
        Self::libssh(opts)
    }
}

#[cfg(feature = "libssh")]
impl From<SshOpts> for ScpFs<LibSshSession> {
    fn from(opts: SshOpts) -> Self {
        Self::libssh(opts)
    }
}

#[cfg(feature = "libssh2")]
impl From<SshOpts> for SftpFs<LibSsh2Session> {
    fn from(opts: SshOpts) -> Self {
        Self::libssh2(opts)
    }
}

#[cfg(feature = "libssh2")]
impl From<SshOpts> for ScpFs<LibSsh2Session> {
    fn from(opts: SshOpts) -> Self {
        Self::libssh2(opts)
    }
}

#[cfg(test)]
mod test {

    use pretty_assertions::assert_eq;

    use super::*;
    use crate::mock::ssh::MockSshKeyStorage;

    #[test]
    fn should_create_key_method() {
        let key_method = KeyMethod::new(
            MethodType::CryptClientServer,
            &[
                "aes128-ctr".to_string(),
                "aes192-ctr".to_string(),
                "aes256-ctr".to_string(),
                "aes128-cbc".to_string(),
                "3des-cbc".to_string(),
            ],
        );
        assert_eq!(
            key_method.prefs().as_str(),
            "aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,3des-cbc"
        );
    }

    #[test]
    fn test_should_tell_whether_pubkey_matches() {
        let identity = SshAgentIdentity::Pubkey(b"hello".to_vec());
        assert!(identity.pubkey_matches(b"hello"));
        assert!(!identity.pubkey_matches(b"world"));

        let identity = SshAgentIdentity::All;
        assert!(identity.pubkey_matches(b"hello"));
    }

    #[test]
    fn should_initialize_ssh_opts() {
        let opts = SshOpts::new("localhost");
        assert_eq!(opts.host.as_str(), "localhost");
        assert!(opts.port.is_none());
        assert!(opts.username.is_none());
        assert!(opts.password.is_none());
        assert!(opts.connection_timeout.is_none());
        assert!(opts.config_file.is_none());
        assert!(opts.home_dir.is_none());
        assert!(opts.key_storage.is_none());
        assert!(opts.methods.is_empty());
    }

    #[test]
    fn should_build_ssh_opts() {
        let opts = SshOpts::new("localhost")
            .port(22)
            .username("foobar")
            .password("qwerty123")
            .connection_timeout(Duration::from_secs(10))
            .config_file(Path::new("/home/pippo/.ssh/config"), ParseRule::STRICT)
            .home_dir(Path::new("/home/pippo"))
            .key_storage(Box::new(MockSshKeyStorage::default()))
            .method(KeyMethod::new(
                MethodType::CryptClientServer,
                &[
                    "aes128-ctr".to_string(),
                    "aes192-ctr".to_string(),
                    "aes256-ctr".to_string(),
                    "aes128-cbc".to_string(),
                    "3des-cbc".to_string(),
                ],
            ));
        assert_eq!(opts.host.as_str(), "localhost");
        assert_eq!(opts.port.unwrap(), 22);
        assert_eq!(opts.username.as_deref().unwrap(), "foobar");
        assert_eq!(opts.password.as_deref().unwrap(), "qwerty123");
        assert_eq!(opts.connection_timeout.unwrap(), Duration::from_secs(10));
        assert_eq!(
            opts.config_file.as_deref().unwrap(),
            Path::new("/home/pippo/.ssh/config")
        );
        assert_eq!(opts.home_dir.as_deref().unwrap(), Path::new("/home/pippo"));
        assert!(opts.key_storage.is_some());
        assert_eq!(opts.methods.len(), 1);
    }
}
