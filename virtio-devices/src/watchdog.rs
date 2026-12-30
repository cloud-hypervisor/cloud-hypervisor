// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause
//
// Copyright © 2020 Intel Corporation
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.

use std::fs::File;
use std::io::Read;
use std::io::{self};
#[cfg(fuzzing)]
use std::mem;
use std::os::unix::io::AsRawFd;
use std::os::unix::io::FromRawFd;
use std::os::unix::io::RawFd;
use std::ptr;
use std::result;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use event_monitor::event;
use log::error;
use log::info;
use seccompiler::SeccompAction;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;
use virtio_queue::Queue;
use virtio_queue::QueueT;
use vm_memory::Bytes;
use vm_memory::GuestAddressSpace;
use vm_memory::guest_memory;
use vm_migration::ComponentError;
use vm_migration::Migratable;
use vm_migration::Pausable;
use vm_migration::Snapshot;
use vm_migration::Snapshottable;
use vm_virtio::AccessPlatform;
use vm_virtio::AccessType;
use vm_virtio::checked_descriptor::CheckedDescriptorError;
use vm_virtio::checked_descriptor::QueueExt;
use vmm_sys_util::eventfd::EventFd;

use super::ActivateError;
use super::ActivateResult;
use super::EPOLL_HELPER_EVENT_LAST;
use super::EpollHelper;
use super::EpollHelperError;
use super::EpollHelperHandler;
use super::Error as DeviceError;
use super::FeatureResult;
use super::VIRTIO_F_ACCESS_PLATFORM;
use super::VIRTIO_F_VERSION_1;
use super::VirtioCommon;
use super::VirtioDevice;
use super::VirtioDeviceType;
use crate::GuestMemory;
use crate::VirtioInterrupt;
use crate::VirtioInterruptType;
use crate::device::ActivationContext;
use crate::seccomp_filters::Thread;
use crate::thread_helper::PauseCommon;

const QUEUE_SIZE: u16 = 8;
const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE];

// New descriptors are pending on the virtio queue.
const QUEUE_AVAIL_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;
// Timer expired
const TIMER_EXPIRED_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 2;

// Number of seconds to check to see if there has been a ping
// This needs to match what the driver is using.
const WATCHDOG_TIMER_INTERVAL: i64 = 15;

// Number of seconds since last ping to trigger reboot
const WATCHDOG_TIMEOUT: u64 = WATCHDOG_TIMER_INTERVAL as u64 + 5;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Failed to create the timer fd")]
    CreateTimerFd(#[source] io::Error),
    #[error("Failed to set up the common virtio device state")]
    CreateVirtioCommon(#[source] io::Error),
    #[error("Error programming timer fd")]
    TimerfdSetup(#[source] io::Error),
    #[error("Descriptor chain too short")]
    DescriptorChainTooShort,
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Invalid descriptor")]
    InvalidDescriptor(#[source] CheckedDescriptorError),
    #[error("Failed to write to guest memory")]
    GuestMemoryWrite(#[source] guest_memory::Error),
    #[error("Failed to get queue event")]
    ReadQueueEvent(#[source] io::Error),
    #[error("Failed to signal used queue")]
    SignalUsedQueue(#[source] DeviceError),
    #[error("Error reading from timer fd")]
    ReadTimer(#[source] io::Error),
    #[error("Error clearing timer")]
    ClearTimer(#[source] io::Error),
    #[error("Error setting timer")]
    SetTimer(#[source] io::Error),
}

struct WatchdogEpollHandler {
    mem: GuestMemory,
    queue: Queue,
    interrupt_cb: Arc<dyn VirtioInterrupt>,
    queue_evt: EventFd,
    kill_evt: EventFd,
    pause_evt: EventFd,
    timer: File,
    last_ping_time: Arc<Mutex<Option<Instant>>>,
    reset_evt: EventFd,
    access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl WatchdogEpollHandler {
    // The main queue is very simple - the driver "pings" the device by passing
    // it a (write-only) descriptor. In response the device writes a 1 into
    // the descriptor and returns it to the driver
    fn process_queue(&mut self) -> result::Result<bool, Error> {
        let queue = &mut self.queue;
        let mut used_descs = false;
        while let Some(mut desc_chain) = queue.pop_checked_chain(
            self.mem.memory(),
            self.access_platform.as_deref(),
            AccessType::Write,
        ) {
            let desc = desc_chain
                .next()
                .ok_or(Error::DescriptorChainTooShort)?
                .map_err(Error::InvalidDescriptor)?;

            desc_chain
                .memory()
                .write_obj(1u8, desc.addr())
                .map_err(Error::GuestMemoryWrite)?;

            // If this is the first "ping" then setup the timer
            let mut last_ping_time = self.last_ping_time.lock().unwrap();
            if last_ping_time.is_none() {
                info!(
                    "First ping received. Starting timer (every {WATCHDOG_TIMER_INTERVAL} seconds)"
                );
                timerfd_setup(&self.timer, WATCHDOG_TIMER_INTERVAL)
                    .map_err(Error::TimerfdSetup)?;
            }
            last_ping_time.replace(Instant::now());

            queue
                .add_used(
                    desc_chain.memory(),
                    desc_chain.head_index(),
                    desc.len(),
                )
                .map_err(Error::QueueAddUsed)?;
            used_descs = true;
        }

        Ok(used_descs)
    }

    fn signal_used_queue(&self) -> result::Result<(), DeviceError> {
        self.interrupt_cb
            .trigger(VirtioInterruptType::Queue(0))
            .map_err(DeviceError::FailedSignalingUsedQueue)
    }

    fn run(
        &mut self,
        pause_common: &PauseCommon,
    ) -> result::Result<(), EpollHelperError> {
        let mut helper = EpollHelper::new(&self.kill_evt, &self.pause_evt)?;
        helper.add_event(self.queue_evt.as_raw_fd(), QUEUE_AVAIL_EVENT)?;
        helper.add_event(self.timer.as_raw_fd(), TIMER_EXPIRED_EVENT)?;
        helper.run(pause_common, self)?;

        Ok(())
    }
}

impl EpollHelperHandler for WatchdogEpollHandler {
    fn handle_event(
        &mut self,
        _helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> result::Result<(), EpollHelperError> {
        let ev_type = event.data as u16;
        match ev_type {
            QUEUE_AVAIL_EVENT => {
                self.queue_evt
                    .read()
                    .map_err(Error::ReadQueueEvent)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;

                let needs_notification = self
                    .process_queue()
                    .map_err(|e| EpollHelperError::ProcessQueue(e.into()))?;
                if needs_notification {
                    self.signal_used_queue()
                        .map_err(Error::SignalUsedQueue)
                        .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;
                }
            }
            TIMER_EXPIRED_EVENT => {
                // When reading from the timerfd you get 8 bytes indicating
                // the number of times this event has elapsed since the last
                // read.
                let mut buf = vec![0; 8];
                self.timer
                    .read_exact(&mut buf)
                    .map_err(Error::ReadTimer)
                    .map_err(|e| EpollHelperError::HandleEvent(e.into()))?;

                if let Some(last_ping_time) =
                    self.last_ping_time.lock().unwrap().as_ref()
                {
                    let now = Instant::now();
                    let gap = now.duration_since(*last_ping_time).as_secs();
                    if gap > WATCHDOG_TIMEOUT {
                        error!(
                            "Watchdog triggered: {gap} seconds since last ping"
                        );
                        self.reset_evt.write(1).ok();
                    }
                }
            }
            _ => {
                return Err(EpollHelperError::UnexpectedEvent(ev_type));
            }
        }
        Ok(())
    }
}

/// Virtio device for exposing a watchdog to the guest
pub struct Watchdog {
    common: VirtioCommon,
    id: String,
    seccomp_action: SeccompAction,
    reset_evt: EventFd,
    last_ping_time: Arc<Mutex<Option<Instant>>>,
    timer: File,
    #[cfg(fuzzing)]
    fuzz_one_shot: bool,
    exit_evt: EventFd,
}

#[derive(Serialize, Deserialize)]
pub struct WatchdogState {
    pub avail_features: u64,
    pub acked_features: u64,
    pub enabled: bool,
}

impl Watchdog {
    /// Create a new virtio watchdog device that will reboot VM if the guest
    /// hangs
    pub fn new(
        id: String,
        access_platform_enabled: bool,
        reset_evt: EventFd,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        state: Option<WatchdogState>,
    ) -> result::Result<Watchdog, Error> {
        let mut last_ping_time = None;
        let (avail_features, acked_features, paused) = if let Some(state) =
            state
        {
            info!("Restoring virtio-watchdog {id}");

            // When restoring enable the watchdog if it was previously enabled.
            // We reset the timer to ensure that we don't unnecessarily reboot
            // due to the offline time.
            if state.enabled {
                last_ping_time = Some(Instant::now());
            }

            (state.avail_features, state.acked_features, true)
        } else {
            let mut avail_features = 1u64 << VIRTIO_F_VERSION_1;
            if access_platform_enabled {
                avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }
            (avail_features, 0, false)
        };

        let timer_fd = timerfd_create().map_err(Error::CreateTimerFd)?;
        // SAFETY: timer_fd is a valid fd
        let timer = unsafe { File::from_raw_fd(timer_fd) };

        Ok(Watchdog {
            common: VirtioCommon {
                device_type: VirtioDeviceType::Watchdog as u32,
                queue_sizes: QUEUE_SIZES.to_vec(),
                avail_features,
                acked_features,
                min_queues: 1,
                ..VirtioCommon::new(paused)
                    .map_err(Error::CreateVirtioCommon)?
            },
            id,
            seccomp_action,
            reset_evt,
            last_ping_time: Arc::new(Mutex::new(last_ping_time)),
            timer,
            #[cfg(fuzzing)]
            fuzz_one_shot: false,
            exit_evt,
        })
    }

    fn state(&self) -> WatchdogState {
        WatchdogState {
            avail_features: self.common.avail_features,
            acked_features: self.common.acked_features,
            enabled: self.last_ping_time.lock().unwrap().is_some(),
        }
    }

    #[cfg(fuzzing)]
    pub fn wait_for_epoll_threads(&mut self) {
        self.common.wait_for_epoll_threads();
    }

    #[cfg(fuzzing)]
    pub fn arm_timer_for_fuzzing(&mut self) -> Result<(), io::Error> {
        self.fuzz_one_shot = true;
        timerfd_setup_one_shot(&self.timer, 0, 1)
    }

    #[cfg(fuzzing)]
    pub fn inject_timer_for_fuzzing(&mut self, timer: File) -> File {
        mem::replace(&mut self.timer, timer)
    }
}

fn timerfd_create() -> Result<RawFd, io::Error> {
    // SAFETY: FFI call, trivially safe
    let res = unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, 0) };
    if res < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(res as RawFd)
    }
}

fn timerfd_setup(timer: &File, secs: i64) -> Result<(), io::Error> {
    timerfd_setup_duration(timer, secs, 0)
}

fn timerfd_setup_duration(
    timer: &File,
    secs: i64,
    nanos: i64,
) -> Result<(), io::Error> {
    timerfd_settime(timer, secs, nanos, secs, nanos)
}

#[cfg(fuzzing)]
fn timerfd_setup_one_shot(
    timer: &File,
    secs: i64,
    nanos: i64,
) -> Result<(), io::Error> {
    timerfd_settime(timer, 0, 0, secs, nanos)
}

fn timerfd_settime(
    timer: &File,
    interval_secs: i64,
    interval_nanos: i64,
    value_secs: i64,
    value_nanos: i64,
) -> Result<(), io::Error> {
    let periodic = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: interval_secs,
            tv_nsec: interval_nanos,
        },
        it_value: libc::timespec {
            tv_sec: value_secs,
            tv_nsec: value_nanos,
        },
    };

    let res =
        // SAFETY: FFI call with correct arguments
        unsafe { libc::timerfd_settime(timer.as_raw_fd(), 0, &periodic, ptr::null_mut()) };

    if res < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl VirtioDevice for Watchdog {
    fn config_size(&self) -> Option<u64> {
        Some(0)
    }

    fn device_type(&self) -> u32 {
        self.common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.common.ack_features(value);
    }

    fn check_features(&self) -> FeatureResult {
        self.common.check_features()
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            ..
        } = context;
        self.common.activate(&queues, Arc::clone(&interrupt_cb))?;
        let (kill_evt, pause_evt) = self.common.dup_eventfds()?;

        let reset_evt = self
            .reset_evt
            .try_clone()
            .map_err(ActivateError::CloneEventFd)?;

        let timer = self
            .timer
            .try_clone()
            .map_err(ActivateError::CloneTimerFd)?;

        let (_, queue, queue_evt) = queues.remove(0);

        let mut handler = WatchdogEpollHandler {
            mem,
            queue,
            interrupt_cb: Arc::clone(&interrupt_cb),
            queue_evt,
            kill_evt,
            pause_evt,
            timer,
            last_ping_time: Arc::clone(&self.last_ping_time),
            reset_evt,
            access_platform: self.common.access_platform(),
        };

        self.common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioWatchdog,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        event!("virtio-device", "activated", "id", &self.id);
        Ok(())
    }

    fn reset(&mut self) {
        self.common.reset();
        event!("virtio-device", "reset", "id", &self.id);
    }

    fn set_access_platform(
        &mut self,
        access_platform: Arc<dyn AccessPlatform>,
    ) {
        self.common.set_access_platform(access_platform);
    }

    fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
        self.common.access_platform()
    }
}

impl Pausable for Watchdog {
    fn pause(&mut self) -> result::Result<(), ComponentError> {
        info!("Watchdog paused - disabling timer");
        timerfd_setup(&self.timer, 0)
            .map_err(Error::ClearTimer)
            .map_err(|e| ComponentError::Pause(e.into()))?;
        self.common.pause()
    }

    fn resume(&mut self) -> result::Result<(), ComponentError> {
        // Reset the timer on pause if it was previously used
        if let Some(last_ping_time) =
            self.last_ping_time.lock().unwrap().as_mut()
        {
            info!(
                "Watchdog resumed - enabling timer (every {WATCHDOG_TIMER_INTERVAL} seconds)"
            );
            *last_ping_time = Instant::now();
            #[cfg(fuzzing)]
            let setup = if self.fuzz_one_shot {
                timerfd_setup_one_shot(&self.timer, 0, 1)
            } else {
                timerfd_setup(&self.timer, WATCHDOG_TIMER_INTERVAL)
            };
            #[cfg(not(fuzzing))]
            let setup = timerfd_setup(&self.timer, WATCHDOG_TIMER_INTERVAL);
            setup
                .map_err(Error::SetTimer)
                .map_err(|e| ComponentError::Resume(e.into()))?;
        }
        self.common.resume()
    }
}

impl Snapshottable for Watchdog {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, ComponentError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Migratable for Watchdog {}
