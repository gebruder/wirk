//! The networks and sidecar container that give one sandbox its only
//! route out.
//!
//! The sandbox joins only the internal network: an `Internal` bridge,
//! with no route off the host and inter-container traffic on, whose one
//! other member is the sidecar. The sidecar also joins the egress
//! network, an ordinary bridge, and connects only to addresses the
//! broker hands it.
//!
//! The internal network is created with no IPv4 address on the host
//! side ([`NO_HOST_ADDRESS_OPTION`]), so the sandbox has no host address
//! to dial, and is checked for it once created: a daemon that gives the
//! host an address anyway has the network removed and the sandbox
//! refused.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bollard::Docker;
use bollard::models::{ContainerCreateBody, HostConfig, NetworkCreateRequest};
use bollard::query_parameters::{
    AttachContainerOptions, CreateContainerOptions, InspectContainerOptions, RemoveContainerOptions,
};
use futures_util::StreamExt;

use crate::egress::{EgressBroker, EgressDecider, InjectRoute};
use crate::{MEMORY_LIMIT, PIDS_LIMIT};

/// The bridge option that keeps the host from taking an IPv4 address on
/// the internal network.
pub const NO_HOST_ADDRESS_OPTION: &str = "com.docker.network.bridge.inhibit_ipv4";

/// The host interface the runtime gives the bridge network `network_id`.
pub fn bridge_interface(network_id: &str) -> String {
    format!("br-{}", network_id.chars().take(12).collect::<String>())
}

/// The IPv4 addresses this host holds on `interface`, or `None` when no
/// interface of that name is visible here.
pub fn host_ipv4(interface: &str) -> Option<Vec<Ipv4Addr>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes a list head into `list`, freed below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut seen = false;
    let mut addresses = Vec::new();
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is a node of the list getifaddrs returned, not yet freed.
        let entry = unsafe { &*at };
        // SAFETY: ifa_name is a NUL-terminated string the node owns.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.ifa_name) };
        if name.to_bytes() == interface.as_bytes() {
            seen = true;
            // SAFETY: ifa_addr, when set, points at a sockaddr of the
            // family it names; AF_INET is a sockaddr_in.
            unsafe {
                if !entry.ifa_addr.is_null()
                    && i32::from((*entry.ifa_addr).sa_family) == libc::AF_INET
                {
                    let sin = &*(entry.ifa_addr as *const libc::sockaddr_in);
                    addresses.push(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                }
            }
        }
        at = entry.ifa_next;
    }
    // SAFETY: `list` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(list) };
    seen.then_some(addresses)
}

/// Whether the internal network `name` leaves the host no IPv4 address
/// on it: the daemon reports no gateway, and where its bridge is visible
/// on this host, the host holds no address there. `Err` says what was
/// found.
pub async fn check_no_host_address(docker: &Docker, name: &str) -> Result<(), String> {
    let network = docker
        .inspect_network(name, None)
        .await
        .map_err(|e| format!("inspect network {name}: {e}"))?;
    let gateways: Vec<String> = network
        .ipam
        .and_then(|ipam| ipam.config)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|c| c.gateway.filter(|g| !g.is_empty()))
        .collect();
    if !gateways.is_empty() {
        return Err(format!(
            "the runtime gave network {name} the gateway {}",
            gateways.join(", ")
        ));
    }
    let id = network.id.unwrap_or_default();
    let interface = bridge_interface(&id);
    match host_ipv4(&interface) {
        Some(held) if !held.is_empty() => Err(format!(
            "the host holds {} on {interface}",
            held.iter()
                .map(Ipv4Addr::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => Ok(()),
    }
}

/// Port the sidecar listens on inside the internal network. Fixed
/// rather than ephemeral: it is a container-private port on a network
/// of its own, so there is nothing to collide with.
pub const SIDECAR_PORT: u16 = 3128;

/// Port the sidecar's injected-route listener is on, for a sandbox
/// that has one.
pub const SIDECAR_INJECT_PORT: u16 = 3129;

/// How long to wait for the sidecar to report its listener is up.
pub const SIDECAR_READY_TIMEOUT: Duration = Duration::from_secs(30);

/// Where the sidecar binary is mounted inside the sidecar container.
const SIDECAR_BIN_TARGET: &str = "/wirken-sidecar";

/// Where the broker socket's directory is mounted inside the sidecar.
const SOCKET_DIR_TARGET: &str = "/run/wirken-egress";

/// File name of the broker socket inside its directory.
const SOCKET_NAME: &str = "egress.sock";

/// Everything that varies between the sandboxes a route is built for.
pub struct SidecarSpec {
    /// Names the networks and the sidecar container:
    /// `<prefix>-<id>`, `<prefix>-out-<id>`, `<prefix>-sidecar-<id>`.
    pub name_prefix: String,
    pub id: String,
    /// Image the sidecar container runs. The binary is mounted into it
    /// and set as the entrypoint, so any Linux image serves.
    pub image: String,
    /// The statically linked binary that runs `egress-sidecar`.
    pub binary: PathBuf,
    /// Labels for both networks and the sidecar container.
    pub labels: HashMap<String, String>,
    /// `uid:gid` the sidecar runs as. `None` keeps the image's user.
    pub user: Option<String>,
    /// Directory created to hold the broker socket, bind-mounted into
    /// the sidecar. Removed at teardown.
    pub socket_dir: PathBuf,
    /// Permission bits for that directory and for the socket. They
    /// must let the sidecar's uid in.
    pub socket_dir_mode: u32,
    pub socket_mode: u32,
    /// The seccomp profile the sidecar runs under: the one the sandbox
    /// it serves runs under, handed over the way the runtime takes it
    /// ([`crate::seccomp::for_runtime`]).
    pub seccomp: crate::seccomp::Seccomp,
    /// What answers the sandbox's injected route. With one, the
    /// sidecar listens on [`SIDECAR_INJECT_PORT`] as well and copies
    /// each connection there to the broker socket.
    pub inject: Option<Arc<dyn InjectRoute>>,
}

/// One sandbox's provisioned route out. Hold it for as long as the
/// sandbox runs, then [`EgressRoute::teardown`].
pub struct EgressRoute {
    pub internal_network: String,
    pub egress_network: String,
    pub sidecar_id: String,
    pub socket_dir: PathBuf,
    pub sidecar_ip: IpAddr,
    /// Whether the sidecar serves an injected route.
    pub injects: bool,
    broker: EgressBroker,
}

impl EgressRoute {
    /// Address the sandbox is handed as its proxy: the sidecar on the
    /// internal network. No host port is involved.
    pub fn proxy_url(&self) -> String {
        format!("http://{}:{}", self.sidecar_ip, SIDECAR_PORT)
    }

    /// Where the sandbox's loopback relay copies to: the sidecar's
    /// injected-route listener. `None` for a route without one.
    pub fn inject_addr(&self) -> Option<std::net::SocketAddr> {
        self.injects
            .then(|| std::net::SocketAddr::new(self.sidecar_ip, SIDECAR_INJECT_PORT))
    }

    /// The proxy variables the sandbox is started with.
    pub fn proxy_env(&self) -> Vec<String> {
        let url = self.proxy_url();
        vec![
            format!("HTTP_PROXY={url}"),
            format!("HTTPS_PROXY={url}"),
            format!("http_proxy={url}"),
            format!("https_proxy={url}"),
            // An inherited NO_PROXY would carve holes in the
            // allowlist for whatever it names; pin it empty.
            "NO_PROXY=".to_string(),
            "no_proxy=".to_string(),
        ]
    }

    /// Whether the sidecar is still running.
    pub async fn sidecar_running(&self, docker: &Docker) -> bool {
        docker
            .inspect_container(&self.sidecar_id, None::<InspectContainerOptions>)
            .await
            .ok()
            .and_then(|c| c.state)
            .and_then(|s| s.running)
            .unwrap_or(false)
    }

    /// Stop the broker, remove the sidecar, both networks, and the
    /// socket directory. Best-effort: the sandbox is already gone, so
    /// a failure here leaks a Docker object rather than leaving reach
    /// open.
    pub async fn teardown(self, docker: &Docker) {
        kill_and_remove(docker, &self.sidecar_id).await;
        drop(self.broker);
        for net in [&self.internal_network, &self.egress_network] {
            if let Err(e) = docker.remove_network(net).await {
                tracing::warn!("could not remove egress network {net}: {e}");
            }
        }
        if let Err(e) = std::fs::remove_dir_all(&self.socket_dir) {
            tracing::warn!(
                "could not remove egress socket dir {}: {e}",
                self.socket_dir.display()
            );
        }
    }
}

/// Create the two networks, bind the broker, and start the sidecar.
///
/// Every failure is an error and removes what was already created:
/// the caller must refuse to start the sandbox, never start it with
/// wider networking or none.
pub async fn provision(
    docker: &Docker,
    spec: SidecarSpec,
    decider: Arc<dyn EgressDecider>,
) -> Result<EgressRoute, String> {
    let internal_network = format!("{}-{}", spec.name_prefix, spec.id);
    let egress_network = format!("{}-out-{}", spec.name_prefix, spec.id);
    let labels = (!spec.labels.is_empty()).then(|| spec.labels.clone());

    // Inter-container communication stays enabled on the internal
    // network: the sandbox reaching its sidecar is the whole point,
    // and that traffic is container-to-container. The isolation comes
    // from the network being `Internal` and per-sandbox, so the only
    // peer on it is this sandbox's own sidecar.
    docker
        .create_network(NetworkCreateRequest {
            name: internal_network.clone(),
            driver: Some("bridge".to_string()),
            internal: Some(true),
            attachable: Some(false),
            enable_ipv6: Some(false),
            options: Some(HashMap::from([(
                NO_HOST_ADDRESS_OPTION.to_string(),
                "true".to_string(),
            )])),
            labels: labels.clone(),
            ..Default::default()
        })
        .await
        .map_err(|e| format!("create internal network: {e}"))?;
    if let Err(why) = check_no_host_address(docker, &internal_network).await {
        let _ = docker.remove_network(&internal_network).await;
        return Err(format!(
            "the internal network would leave the host an address the sandbox could \
             dial, so the sandbox is not started: {why}"
        ));
    }

    if let Err(e) = docker
        .create_network(NetworkCreateRequest {
            name: egress_network.clone(),
            driver: Some("bridge".to_string()),
            enable_ipv6: Some(false),
            labels: labels.clone(),
            ..Default::default()
        })
        .await
    {
        let _ = docker.remove_network(&internal_network).await;
        return Err(format!("create egress network: {e}"));
    }

    let cleanup = |sidecar: Option<String>| {
        let internal_network = internal_network.clone();
        let egress_network = egress_network.clone();
        let socket_dir = spec.socket_dir.clone();
        async move {
            if let Some(id) = sidecar {
                kill_and_remove(docker, &id).await;
            }
            let _ = docker.remove_network(&internal_network).await;
            let _ = docker.remove_network(&egress_network).await;
            let _ = std::fs::remove_dir_all(&socket_dir);
        }
    };

    // The broker socket lives in a directory bind-mounted into the
    // sidecar, so the sidecar reaches the host over the filesystem
    // rather than the network and no host port exists.
    if let Err(e) = create_socket_dir(&spec.socket_dir, spec.socket_dir_mode) {
        cleanup(None).await;
        return Err(format!(
            "create egress socket dir {}: {e}",
            spec.socket_dir.display()
        ));
    }
    let socket_path = spec.socket_dir.join(SOCKET_NAME);
    let mut broker = match EgressBroker::bind(
        socket_path.clone(),
        decider,
        spec.inject.clone(),
        spec.socket_mode,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            cleanup(None).await;
            return Err(format!(
                "bind egress decision broker at {}: {e}",
                socket_path.display()
            ));
        }
    };

    let sidecar_name = format!("{}-sidecar-{}", spec.name_prefix, spec.id);
    let created = match docker
        .create_container(
            Some(CreateContainerOptions {
                name: Some(sidecar_name.clone()),
                platform: String::new(),
            }),
            sidecar_body(&spec, &internal_network, labels),
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            cleanup(None).await;
            return Err(format!("create egress sidecar: {e}"));
        }
    };

    // Second network for the sidecar's own outbound reach. The
    // sandbox never joins it.
    if let Err(e) = docker
        .connect_network(
            &egress_network,
            bollard::models::NetworkConnectRequest {
                container: created.id.clone(),
                ..Default::default()
            },
        )
        .await
    {
        cleanup(Some(created.id)).await;
        return Err(format!("attach sidecar to egress network: {e}"));
    }

    // Attached before the start, so what a sidecar that never reports
    // ready printed can be quoted: the daemon keeps no log to read it
    // from afterwards.
    let output = SidecarOutput::attach(docker, &created.id).await;

    if let Err(e) = docker.start_container(&created.id, None).await {
        cleanup(Some(created.id)).await;
        return Err(format!("start egress sidecar: {e}"));
    }

    if let Err(e) = broker.await_sidecar(SIDECAR_READY_TIMEOUT).await {
        let logs = output.finish().await;
        cleanup(Some(created.id)).await;
        return Err(format!(
            "egress sidecar never became ready: {e}. Sidecar output: {logs}"
        ));
    }
    // A ready sidecar's output is not kept anywhere: the attach is
    // dropped and the daemon logs nothing.
    drop(output);

    let sidecar_ip = match container_ip(docker, &created.id, &internal_network).await {
        Some(ip) => ip,
        None => {
            cleanup(Some(created.id)).await;
            return Err(format!(
                "egress sidecar reported no address on {internal_network}"
            ));
        }
    };

    tracing::info!(
        "egress sidecar {sidecar_name} ready at {sidecar_ip}:{SIDECAR_PORT} on {internal_network}"
    );

    Ok(EgressRoute {
        internal_network,
        egress_network,
        sidecar_id: created.id,
        socket_dir: spec.socket_dir,
        sidecar_ip,
        injects: spec.inject.is_some(),
        broker,
    })
}

/// The sidecar's create body: the binary and the socket directory
/// mounted in, the internal network only until the egress network is
/// connected, and the same floor as any sandbox container, the seccomp
/// profile included. The sidecar is the one container here with a route
/// to the internet, and what it runs is a forwarder: sockets, the
/// broker's Unix socket and threads, none of which the profile refuses.
fn sidecar_body(
    spec: &SidecarSpec,
    internal_network: &str,
    labels: Option<HashMap<String, String>>,
) -> ContainerCreateBody {
    let mut cmd = vec![
        "egress-sidecar".into(),
        "--socket".into(),
        format!("{SOCKET_DIR_TARGET}/{SOCKET_NAME}"),
        "--listen".into(),
        format!("0.0.0.0:{SIDECAR_PORT}"),
    ];
    if spec.inject.is_some() {
        cmd.push("--inject-listen".into());
        cmd.push(format!("0.0.0.0:{SIDECAR_INJECT_PORT}"));
    }
    ContainerCreateBody {
        image: Some(spec.image.clone()),
        entrypoint: Some(vec![SIDECAR_BIN_TARGET.into()]),
        cmd: Some(cmd),
        user: spec.user.clone(),
        labels,
        host_config: Some(HostConfig {
            binds: Some(vec![
                format!("{}:{SIDECAR_BIN_TARGET}:ro", spec.binary.display()),
                format!("{}:{SOCKET_DIR_TARGET}:rw", spec.socket_dir.display()),
            ]),
            network_mode: Some(internal_network.to_string()),
            memory: Some(MEMORY_LIMIT),
            pids_limit: Some(PIDS_LIMIT),
            auto_remove: Some(false),
            cap_drop: Some(vec!["ALL".into()]),
            cap_add: Some(Vec::new()),
            security_opt: Some(
                std::iter::once("no-new-privileges:true".to_string())
                    .chain(spec.seccomp.security_opt())
                    .collect(),
            ),
            readonly_rootfs: Some(true),
            log_config: Some(crate::no_daemon_log()),
            ..Default::default()
        }),
        ..Default::default()
    }
}

fn create_socket_dir(dir: &std::path::Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(dir)?;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode))
}

async fn kill_and_remove(docker: &Docker, id: &str) {
    let _ = docker.kill_container(id, None).await;
    let _ = docker
        .remove_container(
            id,
            Some(RemoveContainerOptions {
                force: true,
                ..Default::default()
            }),
        )
        .await;
}

/// The container's address on `network`, which is what the sandbox
/// is pointed at.
async fn container_ip(docker: &Docker, id: &str, network: &str) -> Option<IpAddr> {
    docker
        .inspect_container(id, None::<InspectContainerOptions>)
        .await
        .ok()
        .and_then(|c| c.network_settings)
        .and_then(|n| n.networks)
        .and_then(|nets| nets.get(network).and_then(|e| e.ip_address.clone()))
        .and_then(|ip| ip.parse().ok())
}

/// The most of a sidecar's output quoted in an error.
const SIDECAR_OUTPUT_BYTES: usize = 2_000;

/// What a starting sidecar prints, read over an attach and used only
/// to explain one that never reported ready. Best-effort: a sidecar
/// that could not be attached to is explained without its output.
/// Dropping it ends the attach.
struct SidecarOutput {
    text: Arc<std::sync::Mutex<String>>,
    reader: Option<tokio::task::JoinHandle<()>>,
}

impl SidecarOutput {
    async fn attach(docker: &Docker, id: &str) -> Self {
        let text = Arc::new(std::sync::Mutex::new(String::new()));
        let attached = docker
            .attach_container(
                id,
                Some(AttachContainerOptions {
                    stream: true,
                    stdout: true,
                    stderr: true,
                    ..Default::default()
                }),
            )
            .await;
        let reader = attached.ok().map(|attached| {
            let text = text.clone();
            let mut stream = attached.output;
            tokio::spawn(async move {
                // Read to the end even once enough is kept, so the
                // sidecar never waits on a reader that stopped.
                while let Some(Ok(chunk)) = stream.next().await {
                    let mut kept = text.lock().unwrap_or_else(|e| e.into_inner());
                    if kept.len() < SIDECAR_OUTPUT_BYTES {
                        kept.push_str(&chunk.to_string());
                    }
                }
            })
        });
        Self { text, reader }
    }

    /// What was printed. A sidecar that exited has closed the attach;
    /// one still running is given a moment to be read.
    async fn finish(mut self) -> String {
        if let Some(reader) = self.reader.as_mut() {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(500), reader).await;
        }
        let kept = self.text.lock().unwrap_or_else(|e| e.into_inner());
        kept.trim().to_string()
    }
}

impl Drop for SidecarOutput {
    fn drop(&mut self) {
        if let Some(reader) = &self.reader {
            reader.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> SidecarSpec {
        SidecarSpec {
            name_prefix: "wirken-mcp-egress".into(),
            id: "abc".into(),
            image: "img:1".into(),
            binary: "/bin/wirken".into(),
            labels: HashMap::from([("k".to_string(), "v".to_string())]),
            user: Some("1000:1000".into()),
            socket_dir: "/run/x".into(),
            socket_dir_mode: 0o700,
            socket_mode: 0o600,
            seccomp: crate::seccomp::Seccomp::Profile,
            inject: None,
        }
    }

    struct NoRoute;

    #[async_trait::async_trait]
    impl InjectRoute for NoRoute {
        async fn serve(&self, _stream: Box<dyn crate::egress::InjectStream>) {}
    }

    /// The second listener is asked for only by a spec with an
    /// injected route.
    #[test]
    fn the_sidecar_listens_for_an_injected_route_only_when_the_spec_has_one() {
        let plain = sidecar_body(&spec(), "net", None);
        assert!(!plain.cmd.unwrap().contains(&"--inject-listen".to_string()));
        let injected = SidecarSpec {
            inject: Some(Arc::new(NoRoute)),
            ..spec()
        };
        let cmd = sidecar_body(&injected, "net", None).cmd.unwrap();
        let at = cmd.iter().position(|a| a == "--inject-listen").unwrap();
        assert_eq!(cmd[at + 1], format!("0.0.0.0:{SIDECAR_INJECT_PORT}"));
    }

    #[test]
    fn the_sidecar_runs_the_mounted_binary_with_the_sandbox_floor() {
        let body = sidecar_body(&spec(), "wirken-mcp-egress-abc", Some(spec().labels));
        assert_eq!(body.entrypoint, Some(vec![SIDECAR_BIN_TARGET.to_string()]));
        assert_eq!(body.cmd.as_ref().unwrap()[0], "egress-sidecar");
        assert_eq!(body.user.as_deref(), Some("1000:1000"));
        assert_eq!(body.labels, Some(spec().labels));
        let host = body.host_config.unwrap();
        assert_eq!(
            host.binds.unwrap(),
            [
                "/bin/wirken:/wirken-sidecar:ro".to_string(),
                "/run/x:/run/wirken-egress:rw".to_string()
            ]
        );
        assert_eq!(host.network_mode.as_deref(), Some("wirken-mcp-egress-abc"));
        assert_eq!(host.cap_drop, Some(vec!["ALL".to_string()]));
        assert_eq!(host.readonly_rootfs, Some(true));
        assert_eq!(host.log_config, Some(crate::no_daemon_log()));
        assert_eq!(host.memory, Some(MEMORY_LIMIT));
        assert_eq!(host.pids_limit, Some(PIDS_LIMIT));
        assert_eq!(
            host.security_opt,
            Some(vec![
                "no-new-privileges:true".to_string(),
                format!("seccomp={}", crate::seccomp::PROFILE),
            ])
        );
        // The resolver is the runtime's: the sidecar is handed
        // addresses the broker resolved and resolves nothing itself.
        assert_eq!(host.dns, None);
        assert_eq!(host.dns_search, None);
    }

    /// Where the runtime reads a profile from a path, the sidecar names
    /// the path, as the sandbox it serves does.
    #[test]
    fn the_sidecar_names_a_profile_given_by_path() {
        let mut spec = spec();
        spec.seccomp = crate::seccomp::Seccomp::ProfileAt("/run/profile/seccomp.json".into());
        let host = sidecar_body(&spec, "net", None).host_config.unwrap();
        assert_eq!(
            host.security_opt,
            Some(vec![
                "no-new-privileges:true".to_string(),
                "seccomp=/run/profile/seccomp.json".to_string(),
            ])
        );
    }
}
