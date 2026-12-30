// Copyright © 2023 Sartura Ltd.
//
// SPDX-License-Identifier: Apache-2.0
//
use std::collections::BTreeSet;
use std::error::Error as StdError;
use std::panic;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::mpsc::Sender;
use std::sync::mpsc::{self};
use std::thread;

use futures_lite::StreamExt;
use futures_lite::future;
use log::error;
use seccompiler::SeccompAction;
use seccompiler::apply_filter;
use util::flatten_error_chain_to_string;
use vmm_sys_util::eventfd::EventFd;
use zbus::connection::Builder;
use zbus::fdo::Result;
use zbus::fdo::{self};
use zbus::interface;
use zbus::object_server;
use zbus::wire::Optional;

use super::ApiAction;
use super::ApiRequest;
use crate::DeviceConfig;
use crate::Error as VmmError;
use crate::NetConfig;
use crate::Result as VmmResult;
use crate::VmConfig;
use crate::api::AddDisk;
use crate::api::Body;
use crate::api::VmAddDevice;
use crate::api::VmAddFs;
use crate::api::VmAddGenericVhostUser;
use crate::api::VmAddNet;
use crate::api::VmAddPmem;
use crate::api::VmAddUserDevice;
use crate::api::VmAddVdpa;
use crate::api::VmAddVsock;
use crate::api::VmBalloonStats;
use crate::api::VmBoot;
use crate::api::VmCancelMigration;
#[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
use crate::api::VmCoredump;
use crate::api::VmCounters;
use crate::api::VmCreate;
use crate::api::VmDelete;
use crate::api::VmInfo;
use crate::api::VmNmi;
use crate::api::VmPause;
use crate::api::VmPowerButton;
use crate::api::VmReboot;
use crate::api::VmReceiveMigration;
use crate::api::VmReceiveMigrationData;
use crate::api::VmRemoveDevice;
use crate::api::VmResize;
use crate::api::VmResizeDisk;
use crate::api::VmResizeZone;
use crate::api::VmRestore;
use crate::api::VmResume;
use crate::api::VmSendMigration;
use crate::api::VmShutdown;
use crate::api::VmSnapshot;
use crate::api::VmmPing;
use crate::api::VmmShutdown;
use crate::config::RestoreConfig;
use crate::external_fds::ExternalFds;
use crate::external_fds::ScmRights;
use crate::external_fds::UpdateFdsComponent;
use crate::seccomp_filters::Thread;
use crate::seccomp_filters::get_seccomp_filter;

pub type DBusApiShutdownChannels =
    (async_channel::Sender<()>, mpsc::Receiver<()>);

pub struct DBusApiOptions {
    pub service_name: String,
    pub object_path: String,
    pub system_bus: bool,
    pub event_monitor_rx: mpsc::Receiver<Arc<String>>,
}

pub struct DBusApi {
    api_notifier: EventFd,
    api_sender: Sender<ApiRequest>,
}

fn api_error(error: impl StdError) -> fdo::Error {
    fdo::Error::Failed(flatten_error_chain_to_string(&error))
}

// This method is intended to ensure that the DBusApi thread has enough time to
// send a response to the VmmShutdown method call before it is terminated. If
// this step is omitted, the thread may be terminated before it can send a
// response, resulting in an error message stating that the message recipient
// disconnected from the message bus without providing a reply.
pub fn dbus_api_graceful_shutdown(ch: DBusApiShutdownChannels) {
    let (send_shutdown, recv_done) = ch;

    // send the shutdown signal and return
    // if it errors out
    if send_shutdown.try_send(()).is_err() {
        return;
    }

    // wait until the D-Bus thread is done or gone
    recv_done.recv().ok();
}

impl DBusApi {
    pub fn new(api_notifier: EventFd, api_sender: Sender<ApiRequest>) -> Self {
        Self {
            api_notifier,
            api_sender,
        }
    }

    fn clone_api_notifier(&self) -> Result<EventFd> {
        self.api_notifier
            .try_clone()
            .map_err(|err| fdo::Error::IOError(err.to_string()))
    }

    async fn vm_action<Action: ApiAction<ResponseBody = Option<Body>>>(
        &self,
        action: &'static Action,
        body: Action::RequestBody,
    ) -> Result<Optional<String>> {
        let api_sender = self.api_sender.clone();
        let api_notifier = self.clone_api_notifier()?;

        let result = blocking::unblock(move || {
            action.send(api_notifier, api_sender, body)
        })
        .await
        .map_err(api_error)?
        // We're using `from_utf8_lossy` here to not deal with the
        // error case of `from_utf8` as we know that `b.body` is valid JSON.
        .map(|b| String::from_utf8_lossy(&b.body).to_string());

        Ok(result.into())
    }
}

#[interface(name = "org.cloudhypervisor.DBusApi1")]
impl DBusApi {
    async fn vmm_ping(&self) -> Result<String> {
        let api_sender = self.api_sender.clone();
        let api_notifier = self.clone_api_notifier()?;

        let result = blocking::unblock(move || {
            VmmPing.send(api_notifier, api_sender, ())
        })
        .await
        .map_err(api_error)?;
        serde_json::to_string(&result).map_err(api_error)
    }

    async fn vmm_shutdown(&self) -> Result<()> {
        let api_sender = self.api_sender.clone();
        let api_notifier = self.clone_api_notifier()?;

        blocking::unblock(move || {
            VmmShutdown.send(api_notifier, api_sender, ())
        })
        .await
        .map_err(api_error)
    }

    async fn vm_add_device(
        &self,
        device_config: String,
    ) -> Result<Optional<String>> {
        let device_config: DeviceConfig =
            serde_json::from_str(&device_config).map_err(api_error)?;
        device_config
            .validate_fds(&ExternalFds::default(), &mut BTreeSet::new())
            .map_err(api_error)?;
        self.vm_action(&VmAddDevice, device_config).await
    }

    async fn vm_add_disk(
        &self,
        disk_config: String,
    ) -> Result<Optional<String>> {
        let disk_config =
            serde_json::from_str(&disk_config).map_err(api_error)?;
        self.vm_action(&AddDisk, disk_config).await
    }

    async fn vm_add_fs(&self, fs_config: String) -> Result<Optional<String>> {
        let fs_config = serde_json::from_str(&fs_config).map_err(api_error)?;
        self.vm_action(&VmAddFs, fs_config).await
    }

    async fn vm_add_generic_vhost_user(
        &self,
        generic_vhost_user_config: String,
    ) -> Result<Optional<String>> {
        let generic_vhost_user_config =
            serde_json::from_str(&generic_vhost_user_config)
                .map_err(api_error)?;
        self.vm_action(&VmAddGenericVhostUser, generic_vhost_user_config)
            .await
    }

    async fn vm_add_net(&self, net_config: String) -> Result<Optional<String>> {
        let net_config: NetConfig =
            serde_json::from_str(&net_config).map_err(api_error)?;
        net_config
            .validate_fds(&ExternalFds::default(), &mut BTreeSet::new())
            .map_err(api_error)?;
        self.vm_action(&VmAddNet, net_config).await
    }

    async fn vm_add_pmem(
        &self,
        pmem_config: String,
    ) -> Result<Optional<String>> {
        let pmem_config =
            serde_json::from_str(&pmem_config).map_err(api_error)?;
        self.vm_action(&VmAddPmem, pmem_config).await
    }

    async fn vm_add_user_device(
        &self,
        vm_add_user_device: String,
    ) -> Result<Optional<String>> {
        let vm_add_user_device =
            serde_json::from_str(&vm_add_user_device).map_err(api_error)?;
        self.vm_action(&VmAddUserDevice, vm_add_user_device).await
    }

    async fn vm_add_vdpa(
        &self,
        vdpa_config: String,
    ) -> Result<Optional<String>> {
        let vdpa_config =
            serde_json::from_str(&vdpa_config).map_err(api_error)?;
        self.vm_action(&VmAddVdpa, vdpa_config).await
    }

    async fn vm_add_vsock(
        &self,
        vsock_config: String,
    ) -> Result<Optional<String>> {
        let vsock_config =
            serde_json::from_str(&vsock_config).map_err(api_error)?;
        self.vm_action(&VmAddVsock, vsock_config).await
    }

    async fn vm_balloon_stats(&self) -> Result<String> {
        let api_sender = self.api_sender.clone();
        let api_notifier = self.clone_api_notifier()?;

        let result = blocking::unblock(move || {
            VmBalloonStats.send(api_notifier, api_sender, ())
        })
        .await
        .map_err(api_error)?;
        serde_json::to_string(&result).map_err(api_error)
    }

    async fn vm_boot(&self) -> Result<()> {
        self.vm_action(&VmBoot, ()).await.map(|_| ())
    }

    #[allow(unused_variables)]
    // zbus doesn't support cfg attributes on interface methods
    // as a workaround, we make the *call to the internal API* conditionally
    // compile and return an error on unsupported platforms.
    async fn vm_coredump(&self, vm_coredump_data: String) -> Result<()> {
        #[cfg(all(target_arch = "x86_64", feature = "guest_debug"))]
        {
            let vm_coredump_data =
                serde_json::from_str(&vm_coredump_data).map_err(api_error)?;
            self.vm_action(&VmCoredump, vm_coredump_data)
                .await
                .map(|_| ())
        }

        #[cfg(not(all(target_arch = "x86_64", feature = "guest_debug")))]
        Err(fdo::Error::Failed(
            "VmCoredump only works on x86_64 with the `guest_debug` feature enabled".to_string(),
        ))
    }

    async fn vm_counters(&self) -> Result<Optional<String>> {
        self.vm_action(&VmCounters, ()).await
    }

    async fn vm_create(&self, vm_config: String) -> Result<()> {
        let api_sender = self.api_sender.clone();
        let api_notifier = self.clone_api_notifier()?;

        let mut vm_config: Box<VmConfig> =
            serde_json::from_str(&vm_config).map_err(api_error)?;

        vm_config
            .update_fds(ExternalFds::default())
            .map_err(api_error)?;

        blocking::unblock(move || {
            VmCreate.send(api_notifier, api_sender, vm_config)
        })
        .await
        .map_err(api_error)?;

        Ok(())
    }

    async fn vm_delete(&self) -> Result<()> {
        self.vm_action(&VmDelete, ()).await.map(|_| ())
    }

    async fn vm_info(&self) -> Result<String> {
        let api_sender = self.api_sender.clone();
        let api_notifier = self.clone_api_notifier()?;

        let result = blocking::unblock(move || {
            VmInfo.send(api_notifier, api_sender, ())
        })
        .await
        .map_err(api_error)?;
        serde_json::to_string(&result).map_err(api_error)
    }

    async fn vm_pause(&self) -> Result<()> {
        self.vm_action(&VmPause, ()).await.map(|_| ())
    }

    async fn vm_nmi(&self) -> Result<()> {
        self.vm_action(&VmNmi, ()).await.map(|_| ())
    }

    async fn vm_power_button(&self) -> Result<()> {
        self.vm_action(&VmPowerButton, ()).await.map(|_| ())
    }

    async fn vm_reboot(&self) -> Result<()> {
        self.vm_action(&VmReboot, ()).await.map(|_| ())
    }

    async fn vm_remove_device(&self, vm_remove_device: String) -> Result<()> {
        let vm_remove_device =
            serde_json::from_str(&vm_remove_device).map_err(api_error)?;
        self.vm_action(&VmRemoveDevice, vm_remove_device)
            .await
            .map(|_| ())
    }

    async fn vm_resize(&self, vm_resize: String) -> Result<()> {
        let vm_resize = serde_json::from_str(&vm_resize).map_err(api_error)?;
        self.vm_action(&VmResize, vm_resize).await.map(|_| ())
    }

    async fn vm_resize_disk(&self, vm_resize_disk: String) -> Result<()> {
        let vm_resize_disk =
            serde_json::from_str(&vm_resize_disk).map_err(api_error)?;
        self.vm_action(&VmResizeDisk, vm_resize_disk)
            .await
            .map(|_| ())
    }

    async fn vm_resize_zone(&self, vm_resize_zone: String) -> Result<()> {
        let vm_resize_zone =
            serde_json::from_str(&vm_resize_zone).map_err(api_error)?;
        self.vm_action(&VmResizeZone, vm_resize_zone)
            .await
            .map(|_| ())
    }

    async fn vm_restore(&self, restore_config: String) -> Result<()> {
        let mut restore_config: RestoreConfig =
            serde_json::from_str(&restore_config).map_err(api_error)?;
        restore_config.consume_fds(Vec::new()).map_err(api_error)?;
        self.vm_action(&VmRestore, restore_config).await.map(|_| ())
    }

    async fn vm_cancel_migration(&self) -> Result<()> {
        self.vm_action(&VmCancelMigration, ()).await.map(|_| ())
    }

    async fn vm_receive_migration(
        &self,
        receive_migration_data: String,
    ) -> Result<()> {
        let mut receive_migration_data: VmReceiveMigrationData =
            serde_json::from_str(&receive_migration_data).map_err(api_error)?;
        receive_migration_data
            .consume_fds(Vec::new())
            .map_err(api_error)?;
        self.vm_action(&VmReceiveMigration, receive_migration_data)
            .await
            .map(|_| ())
    }

    async fn vm_send_migration(
        &self,
        send_migration_data: String,
    ) -> Result<()> {
        let send_migration_data =
            serde_json::from_str(&send_migration_data).map_err(api_error)?;
        self.vm_action(&VmSendMigration, send_migration_data)
            .await
            .map(|_| ())
    }

    async fn vm_resume(&self) -> Result<()> {
        self.vm_action(&VmResume, ()).await.map(|_| ())
    }

    async fn vm_shutdown(&self) -> Result<()> {
        self.vm_action(&VmShutdown, ()).await.map(|_| ())
    }

    async fn vm_snapshot(&self, vm_snapshot_config: String) -> Result<()> {
        let vm_snapshot_config =
            serde_json::from_str(&vm_snapshot_config).map_err(api_error)?;
        self.vm_action(&VmSnapshot, vm_snapshot_config)
            .await
            .map(|_| ())
    }

    // implementation of this function is provided by the `#[zbus(signal)]`
    // macro call
    #[zbus(signal)]
    async fn event(
        ctxt: &object_server::SignalEmitter<'_>,
        event: Arc<String>,
    ) -> zbus::Result<()>;
}

pub fn start_dbus_thread(
    dbus_options: DBusApiOptions,
    api_notifier: EventFd,
    api_sender: Sender<ApiRequest>,
    seccomp_action: &SeccompAction,
    exit_evt: EventFd,
) -> VmmResult<(thread::JoinHandle<VmmResult<()>>, DBusApiShutdownChannels)> {
    let dbus_iface = DBusApi::new(api_notifier, api_sender);
    let runtime = zruntime::SharedRuntime::new()
        .map_err(|e| VmmError::CreateDBusSession(Box::new(e.into())))?;
    let iface_ref = runtime
        .block_on(async move {
            let conn_builder = if dbus_options.system_bus {
                Builder::system()
            } else {
                Builder::session()
            };

            let conn = conn_builder
                .name(dbus_options.service_name)
                .serve_at(dbus_options.object_path.as_str(), dbus_iface)
                .build()
                .await?;

            conn.object_server()
                .interface::<_, DBusApi>(dbus_options.object_path)
                .await
        })
        .map_err(|e| VmmError::CreateDBusSession(e.into()))?;

    let (send_shutdown, recv_shutdown) = async_channel::bounded::<()>(1);
    let (send_done, recv_done) = mpsc::channel::<()>();

    // Retrieve seccomp filter for API thread
    let api_seccomp_filter =
        get_seccomp_filter(seccomp_action, Thread::DBusApi, None)
            .map_err(VmmError::CreateSeccompFilter)?;

    let thread_join_handle = thread::Builder::new()
        .name("dbus-thread".to_string())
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

            panic::catch_unwind(AssertUnwindSafe(move || {
                runtime.block_on(async move {
                    // std channels have no async API, so receive the events
                    // on a blocking thread.
                    let mut events = blocking::Unblock::new(
                        dbus_options.event_monitor_rx.into_iter(),
                    );
                    let forward_events = async {
                        while let Some(event) = events.next().await {
                            DBusApi::event(iface_ref.signal_emitter(), event)
                                .await
                                .ok();
                        }
                        // Keep serving the API if the event monitor is gone.
                        future::pending::<()>().await;
                    };

                    let shutdown = async {
                        recv_shutdown.recv().await.ok();
                    };

                    future::or(shutdown, forward_events).await;
                    send_done.send(()).ok();
                });
            }))
            .map_err(|_| {
                error!("dbus-api thread panicked");
                exit_evt.write(1).ok()
            })
            .ok();

            Ok(())
        })
        .map_err(VmmError::DBusThreadSpawn)?;

    Ok((thread_join_handle, (send_shutdown, recv_done)))
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn disconnected_api() -> DBusApi {
        let (api_sender, api_receiver) = mpsc::channel();
        // Disconnect the VMM so an unexpectedly forwarded request cannot block.
        drop(api_receiver);
        DBusApi::new(EventFd::new(libc::EFD_NONBLOCK).unwrap(), api_sender)
    }

    #[test]
    fn test_vm_create_rejects_required_fds() {
        let api = disconnected_api();

        for config in [
            r#"{"net":[{"id":"net0","fds":[42]}]}"#,
            r#"{"devices":[{"id":"vfio0","fd":42}]}"#,
        ] {
            let error =
                future::block_on(api.vm_create(config.to_owned())).unwrap_err();
            assert_matches!(
                &error,
                fdo::Error::Failed(message) if message.contains("Missing file descriptors"),
                "{error}"
            );
        }
    }

    #[test]
    fn test_vm_hotplug_rejects_required_fds() {
        let api = disconnected_api();
        let errors = [
            future::block_on(
                api.vm_add_net(r#"{"id":"net0","fds":[42]}"#.to_owned()),
            )
            .unwrap_err(),
            future::block_on(
                api.vm_add_device(r#"{"id":"vfio0","fd":42}"#.to_owned()),
            )
            .unwrap_err(),
        ];
        for error in errors {
            assert_matches!(
                &error,
                fdo::Error::Failed(message) if message.contains("Missing file descriptors"),
                "{error}"
            );
        }
    }

    #[test]
    fn test_vm_restore_and_receive_reject_required_fds() {
        let api = disconnected_api();
        for fd_config in [
            r#""vfio_fds":[{"id":"vfio0"}]"#,
            r#""external_fds":[{"target":{"Net":{"id":"net0"}},"expected_fds":1}]"#,
        ] {
            let errors = [
                future::block_on(api.vm_restore(format!(
                    r#"{{"source_url":"file:///tmp/snapshot",{fd_config}}}"#
                )))
                .unwrap_err(),
                future::block_on(api.vm_receive_migration(format!(
                    r#"{{"receiver_url":"unix:/tmp/migration",{fd_config}}}"#
                )))
                .unwrap_err(),
            ];
            for error in errors {
                assert_matches!(
                    &error,
                    fdo::Error::Failed(message) if message.contains("File descriptor count mismatch"),
                    "{error}"
                );
            }
        }
    }
}
