// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::io;
use std::os::unix::io::AsFd;
use std::os::unix::io::IntoRawFd;
use std::os::unix::io::RawFd;
use std::panic;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::result;
use std::sync::LazyLock;
use std::sync::mpsc::Sender;
use std::thread;

use log::error;
use log::info;
use micro_http::Body;
use micro_http::HttpServer;
use micro_http::MediaType;
use micro_http::Method;
use micro_http::Request;
use micro_http::Response;
use micro_http::ServerError;
use micro_http::StatusCode;
use micro_http::Version;
use seccompiler::SeccompAction;
use seccompiler::apply_filter;
use serde_json::Error as SerdeError;
use thiserror::Error;
use util::error_chain_messages;
use util::flatten_error_chain_to_string;
use vmm_sys_util::eventfd::EventFd;

use self::http_endpoint::VmActionHandler;
use self::http_endpoint::VmBalloonStats;
use self::http_endpoint::VmCreate;
use self::http_endpoint::VmInfo;
use self::http_endpoint::VmmPing;
use self::http_endpoint::VmmShutdown;
use crate::Error as VmmError;
use crate::Result;
use crate::api::AddDisk;
use crate::api::ApiError;
use crate::api::ApiRequest;
use crate::api::VmAddDevice;
use crate::api::VmAddFs;
use crate::api::VmAddGenericVhostUser;
use crate::api::VmAddNet;
use crate::api::VmAddPmem;
use crate::api::VmAddUserDevice;
use crate::api::VmAddVdpa;
use crate::api::VmAddVsock;
use crate::api::VmBoot;
use crate::api::VmCancelMigration;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::api::VmCoredump;
use crate::api::VmCounters;
use crate::api::VmDelete;
use crate::api::VmNmi;
use crate::api::VmPause;
use crate::api::VmPowerButton;
use crate::api::VmReboot;
use crate::api::VmReceiveMigration;
use crate::api::VmRemoveDevice;
use crate::api::VmResize;
use crate::api::VmResizeDisk;
use crate::api::VmResizeZone;
use crate::api::VmRestore;
use crate::api::VmResume;
use crate::api::VmSendMigration;
use crate::api::VmShutdown;
use crate::api::VmSnapshot;
use crate::config::ValidationError;
use crate::device_manager::DeviceManagerError;
use crate::external_fds::ScmRightsError;
use crate::external_fds::UpdateFdsError;
use crate::landlock::Landlock;
use crate::locked_unix_listener::LockedUnixListener;
use crate::locked_unix_listener::LockedUnixListenerError;
use crate::memory_manager::Error as MemoryManagerError;
use crate::migration::MigrationError;
use crate::seccomp_filters::Thread;
use crate::seccomp_filters::get_seccomp_filter;
use crate::vm::Error as VmError;

pub mod http_endpoint;

pub type HttpApiHandle = (
    thread::JoinHandle<Result<()>>,
    EventFd,
    Option<LockedUnixListener>,
);

const HTTP_PAYLOAD_MAX_SIZE: usize = 4 << 20;

/// Errors associated with VMM management
#[derive(Error, Debug)]
pub enum HttpError {
    /// API request receive error
    #[error("Failed to deserialize JSON")]
    SerdeJsonDeserialize(#[from] SerdeError),

    /// Attempt to access unsupported HTTP method
    #[error("Bad Request")]
    BadRequest,

    /// Undefined endpoints
    #[error("Unknown API endpoint {0:?}")]
    NotFound(String),

    /// Too many requests
    #[error("Too Many Requests")]
    TooManyRequests,

    /// Cannot duplicate the file descriptors passed with the request
    #[error("Failed to duplicate request file descriptors")]
    CloneRequestFiles(#[source] io::Error),

    /// Cannot duplicate the API notifier
    #[error("Failed to duplicate the API notifier")]
    CloneApiNotifier(#[source] io::Error),

    /// Error from internal API
    #[error("Error from API")]
    ApiError(#[source] ApiError),

    /// Error from SCM_RIGHTS file descriptors
    #[error("Error from SCM_RIGHTS file descriptors")]
    ScmRightsError(#[from] ScmRightsError),

    /// Error updating file descriptors
    #[error("Error updating file descriptors")]
    FdError(#[from] UpdateFdsError),
}

impl HttpError {
    /// Returns the HTTP status code that best matches this error.
    fn status_code(&self) -> StatusCode {
        match self {
            HttpError::SerdeJsonDeserialize(_)
            | HttpError::BadRequest
            | HttpError::ScmRightsError(_)
            | HttpError::FdError(_) => StatusCode::BadRequest,
            HttpError::NotFound(_) => StatusCode::NotFound,
            HttpError::TooManyRequests => StatusCode::TooManyRequests,
            HttpError::CloneRequestFiles(_)
            | HttpError::CloneApiNotifier(_) => StatusCode::InternalServerError,
            HttpError::ApiError(e) => api_error_status_code(e),
        }
    }
}

/// Maps an [`ApiError`] to an HTTP [`StatusCode`].
fn api_error_status_code(error: &ApiError) -> StatusCode {
    if let ApiError::VmReceiveMigration(e)
    | ApiError::VmSendMigration(e)
    | ApiError::VmCancelMigration(e) = error
        && matches!(**e, MigrationError::Conflict(_))
    {
        return StatusCode::Conflict;
    }

    match error.source().and_then(|e| e.downcast_ref::<VmError>()) {
        Some(
            VmError::VmNotCreated
            | VmError::VmMissingConfig
            | VmError::NoDeviceToRemove(_)
            | VmError::DeviceManager(DeviceManagerError::UnknownDeviceId(_)),
        ) => StatusCode::NotFound,
        Some(
            VmError::VmMigrating
            | VmError::VmRestoring
            | VmError::MemoryManager(MemoryManagerError::HotplugDuringRestore)
            | VmError::DeviceManager(DeviceManagerError::IdentifierNotUnique(_)),
        ) => StatusCode::Conflict,
        Some(VmError::ConfigValidation(e)) => match e {
            ValidationError::IdentifierNotUnique(_)
            | ValidationError::DuplicateDevicePath(_) => StatusCode::Conflict,
            _ => StatusCode::BadRequest,
        },
        _ => StatusCode::InternalServerError,
    }
}

const HTTP_ROOT: &str = "/api/v1";

/// Creates the error response's JSON body meant to be sent back to an API
/// client.
///
/// The error message contained in the response is supposed to be user-facing,
/// thus insightful and helpful while balancing technical accuracy and
/// simplicity.
#[expect(clippy::needless_pass_by_value)]
pub fn error_response(error: HttpError) -> Response {
    let mut response = Response::new(Version::Http11, error.status_code());

    info!(
        "HTTP API error response: {}",
        flatten_error_chain_to_string(&error)
    );

    // TODO: Move `api` module from `vmm` to dedicated crate and use a common
    // type definition
    let json = serde_json::to_string(&error_chain_messages(&error)).unwrap();

    let body = Body::new(json);
    response.set_body(body);

    response
}

/// An HTTP endpoint handler interface
pub trait EndpointHandler {
    /// Handles an HTTP request.
    /// After parsing the request, the handler could decide to send an
    /// associated API request down to the VMM API server to e.g. create
    /// or start a VM. The request will block waiting for an answer from the
    /// API server and translate that into an HTTP response.
    fn handle_request(
        &self,
        req: &Request,
        api_notifier: EventFd,
        api_sender: Sender<ApiRequest>,
    ) -> Response {
        // Obtain ownership independently of the borrowed HTTP request.
        let files = match req.files.iter().map(File::try_clone).collect() {
            Ok(files) => files,
            Err(e) => return error_response(HttpError::CloneRequestFiles(e)),
        };
        let res = match req.method() {
            Method::Put => {
                self.put_handler(api_notifier, api_sender, &req.body, files)
            }
            Method::Get => {
                self.get_handler(api_notifier, api_sender, &req.body)
            }
            _ => return Response::new(Version::Http11, StatusCode::BadRequest),
        };

        match res {
            Ok(response_body) => {
                if let Some(body) = response_body {
                    let mut response =
                        Response::new(Version::Http11, StatusCode::OK);
                    response.set_body(body);
                    response
                } else {
                    Response::new(Version::Http11, StatusCode::NoContent)
                }
            }
            Err(e) => error_response(e),
        }
    }

    fn put_handler(
        &self,
        _api_notifier: EventFd,
        _api_sender: Sender<ApiRequest>,
        _body: &Option<Body>,
        _files: Vec<File>,
    ) -> result::Result<Option<Body>, HttpError> {
        Err(HttpError::BadRequest)
    }

    fn get_handler(
        &self,
        _api_notifier: EventFd,
        _api_sender: Sender<ApiRequest>,
        _body: &Option<Body>,
    ) -> result::Result<Option<Body>, HttpError> {
        Err(HttpError::BadRequest)
    }
}

/// An HTTP routes structure.
pub struct HttpRoutes {
    /// routes is a hash table mapping endpoint URIs to their endpoint
    /// handlers.
    pub routes: BTreeMap<String, Box<dyn EndpointHandler + Sync + Send>>,
}

macro_rules! endpoint {
    ($path:expr) => {
        format!("{}{}", HTTP_ROOT, $path)
    };
}

/// HTTP_ROUTES contain all the cloud-hypervisor HTTP routes.
pub static HTTP_ROUTES: LazyLock<HttpRoutes> = LazyLock::new(|| {
    let mut r = HttpRoutes {
        routes: BTreeMap::new(),
    };

    r.routes.insert(
        endpoint!("/vm.add-device"),
        Box::new(VmActionHandler::new(&VmAddDevice)),
    );
    r.routes.insert(
        endpoint!("/vm.add-user-device"),
        Box::new(VmActionHandler::new(&VmAddUserDevice)),
    );
    r.routes.insert(
        endpoint!("/vm.add-disk"),
        Box::new(VmActionHandler::new(&AddDisk)),
    );
    r.routes.insert(
        endpoint!("/vm.add-fs"),
        Box::new(VmActionHandler::new(&VmAddFs)),
    );
    r.routes.insert(
        endpoint!("/vm.add-generic-vhost-user"),
        Box::new(VmActionHandler::new(&VmAddGenericVhostUser)),
    );
    r.routes.insert(
        endpoint!("/vm.add-net"),
        Box::new(VmActionHandler::new(&VmAddNet)),
    );
    r.routes.insert(
        endpoint!("/vm.add-pmem"),
        Box::new(VmActionHandler::new(&VmAddPmem)),
    );
    r.routes.insert(
        endpoint!("/vm.add-vdpa"),
        Box::new(VmActionHandler::new(&VmAddVdpa)),
    );
    r.routes.insert(
        endpoint!("/vm.add-vsock"),
        Box::new(VmActionHandler::new(&VmAddVsock)),
    );
    r.routes.insert(
        endpoint!("/vm.boot"),
        Box::new(VmActionHandler::new(&VmBoot)),
    );
    r.routes
        .insert(endpoint!("/vm.balloon-stats"), Box::new(VmBalloonStats {}));
    r.routes.insert(
        endpoint!("/vm.counters"),
        Box::new(VmActionHandler::new(&VmCounters)),
    );
    r.routes
        .insert(endpoint!("/vm.create"), Box::new(VmCreate {}));
    r.routes.insert(
        endpoint!("/vm.delete"),
        Box::new(VmActionHandler::new(&VmDelete)),
    );
    r.routes.insert(endpoint!("/vm.info"), Box::new(VmInfo {}));
    r.routes.insert(
        endpoint!("/vm.pause"),
        Box::new(VmActionHandler::new(&VmPause)),
    );
    r.routes.insert(
        endpoint!("/vm.power-button"),
        Box::new(VmActionHandler::new(&VmPowerButton)),
    );
    r.routes.insert(
        endpoint!("/vm.reboot"),
        Box::new(VmActionHandler::new(&VmReboot)),
    );
    r.routes.insert(
        endpoint!("/vm.receive-migration"),
        Box::new(VmActionHandler::new(&VmReceiveMigration)),
    );
    r.routes.insert(
        endpoint!("/vm.remove-device"),
        Box::new(VmActionHandler::new(&VmRemoveDevice)),
    );
    r.routes.insert(
        endpoint!("/vm.resize"),
        Box::new(VmActionHandler::new(&VmResize)),
    );
    r.routes.insert(
        endpoint!("/vm.resize-disk"),
        Box::new(VmActionHandler::new(&VmResizeDisk)),
    );
    r.routes.insert(
        endpoint!("/vm.resize-zone"),
        Box::new(VmActionHandler::new(&VmResizeZone)),
    );
    r.routes.insert(
        endpoint!("/vm.restore"),
        Box::new(VmActionHandler::new(&VmRestore)),
    );
    r.routes.insert(
        endpoint!("/vm.resume"),
        Box::new(VmActionHandler::new(&VmResume)),
    );
    r.routes.insert(
        endpoint!("/vm.send-migration"),
        Box::new(VmActionHandler::new(&VmSendMigration)),
    );
    r.routes.insert(
        endpoint!("/vm.cancel-migration"),
        Box::new(VmActionHandler::new(&VmCancelMigration)),
    );
    r.routes.insert(
        endpoint!("/vm.shutdown"),
        Box::new(VmActionHandler::new(&VmShutdown)),
    );
    r.routes.insert(
        endpoint!("/vm.snapshot"),
        Box::new(VmActionHandler::new(&VmSnapshot)),
    );
    #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
    r.routes.insert(
        endpoint!("/vm.coredump"),
        Box::new(VmActionHandler::new(&VmCoredump)),
    );
    r.routes
        .insert(endpoint!("/vmm.ping"), Box::new(VmmPing {}));
    r.routes
        .insert(endpoint!("/vmm.shutdown"), Box::new(VmmShutdown {}));
    r.routes
        .insert(endpoint!("/vm.nmi"), Box::new(VmActionHandler::new(&VmNmi)));

    r
});

fn handle_http_request(
    request: &Request,
    api_notifier: &EventFd,
    api_sender: &Sender<ApiRequest>,
) -> Response {
    let path = request.uri().get_abs_path().to_string();
    let mut response = match HTTP_ROUTES.routes.get(&path) {
        Some(route) => match api_notifier.try_clone() {
            Ok(notifier) => {
                route.handle_request(request, notifier, api_sender.clone())
            }
            Err(e) => error_response(HttpError::CloneApiNotifier(e)),
        },
        None => error_response(HttpError::NotFound(path)),
    };

    response.set_server("Cloud Hypervisor API");
    response.set_content_type(MediaType::ApplicationJson);
    response
}

fn start_http_thread(
    mut server: HttpServer,
    api_notifier: EventFd,
    api_sender: Sender<ApiRequest>,
    seccomp_action: &SeccompAction,
    exit_evt: EventFd,
    landlock_enable: bool,
    locked_listener: Option<LockedUnixListener>,
) -> Result<HttpApiHandle> {
    // Retrieve seccomp filter for API thread
    let api_seccomp_filter =
        get_seccomp_filter(seccomp_action, Thread::HttpApi, None)
            .map_err(VmmError::CreateSeccompFilter)?;

    let api_shutdown_fd =
        EventFd::new(libc::EFD_NONBLOCK).map_err(VmmError::EventFdCreate)?;
    let api_shutdown_fd_clone = api_shutdown_fd.try_clone().unwrap();

    server.set_payload_max_size(HTTP_PAYLOAD_MAX_SIZE);
    server
        .add_kill_switch(api_shutdown_fd_clone)
        .map_err(VmmError::CreateApiServer)?;

    let thread = thread::Builder::new()
        .name("http-server".to_string())
        .spawn(move || {
            // Apply seccomp filter for API thread.
            if !api_seccomp_filter.is_empty() {
                apply_filter(&api_seccomp_filter)
                    .map_err(VmmError::ApplySeccompFilter)
                    .inspect_err(|e| {
                        error!(
                            "Error applying seccomp filter: {}",
                            flatten_error_chain_to_string(e)
                        );
                        exit_evt.write(1).ok();
                    })?;
            }

            if landlock_enable {
                Landlock::new()
                    .map_err(VmmError::CreateLandlock)?
                    .restrict_self()
                    .map_err(VmmError::ApplyLandlock)
                    .inspect_err(|e| {
                        error!(
                            "Error applying landlock to http-server thread: {}",
                            flatten_error_chain_to_string(e)
                        );
                        exit_evt.write(1).ok();
                    })?;
            }

            panic::catch_unwind(AssertUnwindSafe(move || {
                server.start_server().unwrap();
                loop {
                    match server.requests() {
                        Ok(request_vec) => {
                            for server_request in request_vec {
                                if let Err(e) = server.respond(server_request.process(|request| {
                                    handle_http_request(request, &api_notifier, &api_sender)
                                })) {
                                    error!("HTTP server error on response: {e}");
                                }
                            }
                        }
                        Err(ServerError::ShutdownEvent) => {
                            server.flush_outgoing_writes();
                            return;
                        }
                        Err(e) => {
                            error!("HTTP server error on retrieving incoming request. Error: {e}");
                        }
                    }
                }
            }))
            .map_err(|_| {
                error!("http-server thread panicked");
                exit_evt.write(1).ok()
            })
            .ok();

            Ok(())
        })
        .map_err(VmmError::HttpThreadSpawn)?;

    Ok((thread, api_shutdown_fd, locked_listener))
}

pub fn start_http_path_thread(
    path: &str,
    api_notifier: EventFd,
    api_sender: Sender<ApiRequest>,
    seccomp_action: &SeccompAction,
    exit_evt: EventFd,
    landlock_enable: bool,
) -> Result<HttpApiHandle> {
    let socket_path = PathBuf::from(path);

    let locked_listener =
        LockedUnixListener::bind(&socket_path).map_err(|e| match e {
            LockedUnixListenerError::InUse(path) => {
                VmmError::ApiSocketInUse(path)
            }
            LockedUnixListenerError::Io { path, source } => {
                VmmError::CreateApiServerSocket { path, source }
            }
        })?;

    let server_fd =
        locked_listener.as_fd().try_clone_to_owned().map_err(|e| {
            VmmError::CreateApiServerSocket {
                path: socket_path,
                source: e,
            }
        })?;

    // SAFETY: Valid FD just duplicated
    let server = unsafe { HttpServer::new_from_fd(server_fd.into_raw_fd()) }
        .map_err(VmmError::CreateApiServer)?;

    start_http_thread(
        server,
        api_notifier,
        api_sender,
        seccomp_action,
        exit_evt,
        landlock_enable,
        Some(locked_listener),
    )
}

pub fn start_http_fd_thread(
    fd: RawFd,
    api_notifier: EventFd,
    api_sender: Sender<ApiRequest>,
    seccomp_action: &SeccompAction,
    exit_evt: EventFd,
    landlock_enable: bool,
) -> Result<HttpApiHandle> {
    // SAFETY: Valid FD
    let server = unsafe { HttpServer::new_from_fd(fd) }
        .map_err(VmmError::CreateApiServer)?;
    start_http_thread(
        server,
        api_notifier,
        api_sender,
        seccomp_action,
        exit_evt,
        landlock_enable,
        None,
    )
}

pub fn http_api_graceful_shutdown(http_handle: HttpApiHandle) -> Result<()> {
    // `_locked_listener` is dropped after the join, on a thread allowed to
    // unlink the socket.
    let (api_thread, api_shutdown_fd, _locked_listener) = http_handle;

    api_shutdown_fd.write(1).unwrap();
    api_thread.join().map_err(VmmError::ThreadCleanup)?
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;
    use crate::migration::error::MigrationConflictError;

    #[test]
    fn test_missing_target_maps_to_not_found() {
        assert_eq!(
            api_error_status_code(&ApiError::VmInfo(VmError::VmNotCreated)),
            StatusCode::NotFound
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmRemoveDevice(
                VmError::NoDeviceToRemove("dev0".to_string())
            )),
            StatusCode::NotFound
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmRemoveDevice(
                VmError::DeviceManager(DeviceManagerError::UnknownDeviceId(
                    "dev0".to_string()
                ))
            )),
            StatusCode::NotFound
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmResizeDisk(
                VmError::DeviceManager(DeviceManagerError::UnknownDeviceId(
                    "disk0".to_string()
                ))
            )),
            StatusCode::NotFound
        );
    }

    #[test]
    fn test_duplicate_identifier_or_path_maps_to_conflict() {
        assert_eq!(
            api_error_status_code(&ApiError::VmAddDisk(
                VmError::ConfigValidation(
                    ValidationError::IdentifierNotUnique("disk0".to_string())
                )
            )),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmAddVdpa(
                VmError::ConfigValidation(
                    ValidationError::IdentifierNotUnique("vdpa0".to_string())
                )
            )),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmAddDevice(
                VmError::ConfigValidation(
                    ValidationError::DuplicateDevicePath(
                        "/dev/foo".to_string()
                    )
                )
            )),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmRestore(
                VmError::ConfigValidation(
                    ValidationError::IdentifierNotUnique("net0".to_string())
                )
            )),
            StatusCode::Conflict
        );
        // E.g. hotplug with the id of a device whose removal is pending.
        assert_eq!(
            api_error_status_code(&ApiError::VmAddDisk(
                VmError::DeviceManager(
                    DeviceManagerError::IdentifierNotUnique(
                        "disk0".to_string()
                    )
                )
            )),
            StatusCode::Conflict
        );
    }

    #[test]
    fn test_invalid_config_maps_to_bad_request() {
        assert_eq!(
            api_error_status_code(&ApiError::VmAddDisk(
                VmError::ConfigValidation(ValidationError::InvalidIdentifier(
                    "__disk0".to_string()
                ))
            )),
            StatusCode::BadRequest
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmAddDisk(
                VmError::ConfigValidation(
                    ValidationError::BalloonLargerThanRam(1024, 512)
                )
            )),
            StatusCode::BadRequest
        );
    }

    #[test]
    fn test_state_conflicts_map_to_conflict() {
        assert_eq!(
            api_error_status_code(&ApiError::VmmShutdown(VmError::VmMigrating)),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmAddNet(VmError::VmMigrating)),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmSnapshot(VmError::VmRestoring)),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmSendMigration(Box::new(
                MigrationError::Conflict(
                    MigrationConflictError::MigrationInProgress
                )
            ))),
            StatusCode::Conflict
        );
        assert_eq!(
            api_error_status_code(&ApiError::VmReceiveMigration(Box::new(
                MigrationError::Conflict(
                    MigrationConflictError::VmAlreadyExists
                )
            ))),
            StatusCode::Conflict
        );
    }

    #[test]
    fn test_other_errors_map_to_internal_server_error() {
        assert_eq!(
            api_error_status_code(&ApiError::VmBoot(VmError::EventFdClone(
                io::Error::other("test")
            ))),
            StatusCode::InternalServerError
        );
    }
}
