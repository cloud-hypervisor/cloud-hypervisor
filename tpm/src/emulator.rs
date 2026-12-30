// Copyright © 2022, Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::io::Read;
use std::io::Write;
use std::io::{self};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::path::PathBuf;
use std::result;
use std::time::Duration;

use log::debug;
use log::error;
use serde::Deserialize;
use serde::Serialize;
use thiserror::Error;

use crate::socket::SocketDev;
use crate::socket::{self};
use crate::Commands;
use crate::Ptm;
use crate::PtmCap;
use crate::PtmEst;
use crate::PtmInit;
use crate::PtmResult;
use crate::PtmSetBufferSize;
use crate::TPM_CRB_BUFFER_MAX;
use crate::TPM_SUCCESS;

const TPM_REQ_HDR_SIZE: usize = 10;
const TPM_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);
const TPM_RC_INITIALIZE: u32 = 0x100;
const TPM_BAD_ORDINAL: u32 = 0x0a;
const TPM_RETRY: u32 = 0x800;
const STATE_BLOB_MAX_SIZE: usize = 512 * 1024;
const LOCK_STORAGE_RETRIES: u32 = 300;
const TPM2_STARTUP_CLEAR: [u8; 12] = [
    0x80, 0x01, // TPM_ST_NO_SESSIONS
    0x00, 0x00, 0x00, 0x0c, // commandSize
    0x00, 0x00, 0x01, 0x44, // TPM_CC_Startup
    0x00, 0x00, // TPM_SU_CLEAR
];

fn startup_response_is_ok(response_code: u32) -> bool {
    response_code == TPM_SUCCESS || response_code == TPM_RC_INITIALIZE
}

/* capability flags returned by PTM_GET_CAPABILITY */
const PTM_CAP_INIT: u64 = 1;
const PTM_CAP_SHUTDOWN: u64 = 1 << 1;
const PTM_CAP_GET_TPMESTABLISHED: u64 = 1 << 2;
const PTM_CAP_SET_LOCALITY: u64 = 1 << 3;
const PTM_CAP_CANCEL_TPM_CMD: u64 = 1 << 5;
const PTM_CAP_RESET_TPMESTABLISHED: u64 = 1 << 7;
const PTM_CAP_GET_STATEBLOB: u64 = 1 << 8;
const PTM_CAP_SET_STATEBLOB: u64 = 1 << 9;
const PTM_CAP_STOP: u64 = 1 << 10;
const PTM_CAP_SET_DATAFD: u64 = 1 << 12;
const PTM_CAP_SET_BUFFERSIZE: u64 = 1 << 13;
const PTM_CAP_LOCK_STORAGE: u64 = 1 << 16;

const PTM_BLOB_TYPE_PERMANENT: u32 = 1;
const PTM_BLOB_TYPE_VOLATILE: u32 = 2;
const PTM_BLOB_TYPE_SAVESTATE: u32 = 3;
const PTM_STATE_FLAG_DECRYPTED: u32 = 1;
const PTM_INIT_FLAG_DELETE_VOLATILE: u32 = 1;

fn be_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

///Check if the input command is selftest
pub fn is_selftest(input: &[u8]) -> bool {
    if input.len() >= TPM_REQ_HDR_SIZE {
        let ordinal: &[u8; 4] = input[6..6 + 4]
            .as_array()
            .expect("slice with incorrect length");

        return u32::from_ne_bytes(*ordinal).to_be() == 0x143;
    }
    false
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("TPM socket path {} does not exist", .0.display())]
    SocketPathMissing(PathBuf),
    #[error("Could not initialise TPM emulator socket {path:?}")]
    InitializeSocket {
        path: PathBuf,
        #[source]
        source: socket::Error,
    },
    #[error("Required capabilities not supported by TPM backend")]
    MissingCapabilities,
    #[error("Emulator does not support cancel command capability")]
    CancelUnsupported,
    #[error("Failed to create data fd to pass to swtpm")]
    PrepareDataFd(#[source] io::Error),
    #[error("Failed to write control command {cmd:?}")]
    ControlCmdWrite {
        cmd: Commands,
        #[source]
        source: socket::Error,
    },
    #[error("Truncated write for control command {0:?}")]
    ControlCmdTruncatedWrite(Commands),
    #[error("Response size too large for control command {cmd:?}: max 16, wanted {wanted}")]
    ControlCmdResponseTooLarge { cmd: Commands, wanted: usize },
    #[error("Failed to read response for control command {cmd:?}")]
    ControlCmdRead {
        cmd: Commands,
        #[source]
        source: socket::Error,
    },
    #[error("Control command {cmd:?} returned error code {code:#X}")]
    ControlCmdFailed { cmd: Commands, code: u32 },
    #[error("Failed to convert response for control command {cmd:?} to PTM")]
    ControlCmdConvertPtm {
        cmd: Commands,
        #[source]
        source: crate::Error,
    },
    #[error("TPM data socket has not been prepared")]
    DataSocketNotPrepared,
    #[error("Failed to send TPM command over data fd")]
    SendCommand(#[source] io::Error),
    #[error("Failed to receive TPM response over data fd")]
    ReceiveResponse(#[source] io::Error),
    #[error("Self test response should have at least 10 bytes, got {0}")]
    SelfTestShortResponse(usize),
    #[error("TPM2_Startup(CLEAR) returned error code {0:#X}")]
    StartupClearFailed(u32),
    #[error("Invalid TPM state blob of type {0}")]
    InvalidStateBlob(u32),
    #[error("TPM backend cannot restore a saved state")]
    RestoreNotSupported,
}

type Result<T> = result::Result<T, Error>;

#[derive(Serialize, Deserialize)]
pub struct StateBlob {
    pub flags: u32,
    pub data: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct StateBlobs {
    pub permanent: StateBlob,
    pub volatile: StateBlob,
    pub savestate: StateBlob,
}

pub struct BackendCmd<'a> {
    // This buffer is used for both input and output.
    // When used for input, the length of the data is input_len.
    pub buffer: &'a mut [u8],
    pub input_len: usize,
}

pub struct Emulator {
    caps: PtmCap, /* capabilities of the TPM */
    control_socket: SocketDev,
    data_socket: Option<UnixStream>,
    established_bit_cached: bool,
    established_bit: bool,
}

impl Emulator {
    /// Create Emulator Instance
    ///
    /// # Arguments
    ///
    /// * `path` - A path to the Unix Domain Socket swtpm is listening on
    pub fn new(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::SocketPathMissing(path.to_path_buf()));
        }
        let mut socket = SocketDev::new();
        socket.init(path).map_err(|e| Error::InitializeSocket {
            path: path.to_path_buf(),
            source: e,
        })?;

        let mut emulator = Self {
            caps: 0,
            control_socket: socket,
            data_socket: None,
            established_bit_cached: false,
            established_bit: false,
        };

        emulator.prepare_data_fd()?;

        emulator.probe_caps()?;
        if !emulator.check_caps() {
            return Err(Error::MissingCapabilities);
        }

        // Note: The TPM establishment flag can only be queried after the TPM
        // has been initialized via CMD_INIT. swtpm rejects most control
        // commands (returning PTM_BAD_ORDINAL = 0x0A) before initialization,
        // so we defer the establishment-flag check to `get_established_flag()`
        // which is invoked later (e.g. on guest reads of CRB_LOC_STATE) after
        // `Tpm::reset()` has issued CMD_INIT.

        Ok(emulator)
    }

    /// Create socketpair, assign one socket/FD as data_fd to Control Socket
    /// The other socket/FD will be assigned to msg_fd, which will be sent to
    /// swtpm via CmdSetDatafd control command
    fn prepare_data_fd(&mut self) -> Result<()> {
        let mut res: PtmResult = 0;

        let (data_socket, swtpm_socket) =
            UnixStream::pair().map_err(Error::PrepareDataFd)?;
        debug!(
            "data fd to be configured in swtpm = {:?}",
            swtpm_socket.as_raw_fd()
        );
        self.control_socket.set_msgfd(swtpm_socket.into());
        self.run_control_cmd(
            Commands::CmdSetDatafd,
            &mut res,
            0,
            size_of::<u32>(),
        )?;
        debug!(
            "data fd in cloud-hypervisor = {:?}",
            data_socket.as_raw_fd()
        );

        data_socket
            .set_read_timeout(Some(TPM_STARTUP_TIMEOUT))
            .map_err(Error::PrepareDataFd)?;
        self.control_socket.set_datafd(data_socket.as_raw_fd());
        self.data_socket = Some(data_socket);
        Ok(())
    }

    /// Gather TPM Capabilities and cache them in Emulator
    fn probe_caps(&mut self) -> Result<()> {
        let mut caps: u64 = 0;
        self.run_control_cmd(
            Commands::CmdGetCapability,
            &mut caps,
            0,
            size_of::<u64>(),
        )?;
        self.caps = caps;
        Ok(())
    }

    /// Check if minimum set of capabilities are supported
    fn check_caps(&mut self) -> bool {
        /* min. required capabilities for TPM 2.0 */
        let caps: PtmCap = PTM_CAP_INIT
            | PTM_CAP_SHUTDOWN
            | PTM_CAP_GET_TPMESTABLISHED
            | PTM_CAP_SET_LOCALITY
            | PTM_CAP_RESET_TPMESTABLISHED
            | PTM_CAP_SET_DATAFD
            | PTM_CAP_STOP
            | PTM_CAP_SET_BUFFERSIZE;

        (self.caps & caps) == caps
    }

    /// # Arguments
    ///
    /// * `cmd` - Control Command to run
    /// * `msg` - Optional msg to be sent along with Control Command
    /// * `msg_len_in` - len of 'msg' in bytes, if passed
    /// * `msg_len_out` - length of expected output from Control Command in
    ///   bytes
    fn run_control_cmd(
        &mut self,
        cmd: Commands,
        msg: &mut dyn Ptm,
        msg_len_in: usize,
        msg_len_out: usize,
    ) -> Result<()> {
        debug!("Control Cmd to send : {cmd:02X?}");

        let cmd_no = (cmd as u32).to_be_bytes();
        let n = size_of::<u32>() + msg_len_in;

        let converted_req = msg.ptm_to_request();
        debug!("converted request: {converted_req:02X?}");

        let mut buf = Vec::<u8>::with_capacity(n);

        buf.extend(cmd_no);
        buf.extend(converted_req);
        debug!("full Control request {buf:02X?}");
        self.write_control_cmd(cmd, &buf)?;

        // The largest response is 16 bytes so far.
        if msg_len_out > 16 {
            return Err(Error::ControlCmdResponseTooLarge {
                cmd,
                wanted: msg_len_out,
            });
        }

        let mut output = [0u8; 16];

        // Every Control Cmd gets at least a result code (4 bytes) in response.
        // The full response length is given by `msg_len_out`. On a SOCK_STREAM
        // socket the response may arrive in more than one chunk, so we cannot
        // rely on a single `read()` returning the full payload.
        //
        // Additionally, when swtpm encounters an error processing a control
        // command, the swtpm control protocol returns only the 4-byte result
        // code (e.g. before CMD_INIT some commands return PTM_BAD_ORDINAL =
        // 0x0A). In that case we must not block waiting for more bytes, so we
        // first read the 4-byte result code, and only read the remainder of
        // `msg_len_out` if the command succeeded.
        let result_len = size_of::<u32>();
        self.control_socket
            .read_exact(&mut output, result_len)
            .map_err(|source| Error::ControlCmdRead { cmd, source })?;

        let result_code =
            u32::from_be_bytes(*output[0..result_len].as_array().unwrap());
        if result_code != TPM_SUCCESS {
            // swtpm returns only the 4-byte result code on error. Propagate
            // the failure without attempting to read or parse a payload that
            // will never arrive.
            msg.set_result_code(result_code);
            return Err(Error::ControlCmdFailed {
                cmd,
                code: result_code,
            });
        }

        let read_size = if msg_len_out > result_len {
            self.control_socket
                .read_exact(&mut output[result_len..], msg_len_out - result_len)
                .map_err(|source| Error::ControlCmdRead { cmd, source })?;
            msg_len_out
        } else {
            result_len
        };

        if msg_len_out != 0 {
            msg.update_ptm_with_response(&output[0..read_size])
                .map_err(|source| Error::ControlCmdConvertPtm {
                    cmd,
                    source,
                })?;
        }

        if msg.get_result_code() != TPM_SUCCESS {
            return Err(Error::ControlCmdFailed {
                cmd,
                code: msg.get_result_code(),
            });
        }
        debug!("Control Cmd Response : {:02X?}", &output[0..read_size]);
        Ok(())
    }

    fn write_control_cmd(&mut self, cmd: Commands, buf: &[u8]) -> Result<()> {
        let written = self
            .control_socket
            .write(buf)
            .map_err(|source| Error::ControlCmdWrite { cmd, source })?;
        if written < buf.len() {
            return Err(Error::ControlCmdTruncatedWrite(cmd));
        }
        Ok(())
    }

    fn read_control(&mut self, cmd: Commands, buf: &mut [u8]) -> Result<()> {
        let len = buf.len();
        self.control_socket
            .read_exact(buf, len)
            .map_err(|source| Error::ControlCmdRead { cmd, source })?;
        Ok(())
    }

    fn read_control_u32(&mut self, cmd: Commands) -> Result<u32> {
        let mut buf = [0; 4];
        self.read_control(cmd, &mut buf)?;
        Ok(u32::from_be_bytes(buf))
    }

    pub fn get_state_blobs(&mut self) -> Result<Option<StateBlobs>> {
        if self.caps & PTM_CAP_GET_STATEBLOB == 0 {
            return Ok(None);
        }
        let permanent = self.get_state_blob(PTM_BLOB_TYPE_PERMANENT)?;
        let volatile = self.get_state_blob(PTM_BLOB_TYPE_VOLATILE)?;
        if permanent.data.is_empty() {
            return Err(Error::InvalidStateBlob(PTM_BLOB_TYPE_PERMANENT));
        }
        if volatile.data.is_empty() {
            return Err(Error::InvalidStateBlob(PTM_BLOB_TYPE_VOLATILE));
        }
        // swtpm takes the retrieval of the savestate blob as the hand over.
        let savestate = self.get_state_blob(PTM_BLOB_TYPE_SAVESTATE)?;
        Ok(Some(StateBlobs {
            permanent,
            volatile,
            savestate,
        }))
    }

    fn get_state_blob(&mut self, blob_type: u32) -> Result<StateBlob> {
        let cmd = Commands::CmdGetStateBlob;
        let request = [cmd as u32, PTM_STATE_FLAG_DECRYPTED, blob_type, 0];
        self.write_control_cmd(cmd, &be_bytes(&request))?;
        // swtpm answers a refused command with the result code only.
        let code = self.read_control_u32(cmd)?;
        if code == TPM_BAD_ORDINAL {
            return Err(Error::ControlCmdFailed { cmd, code });
        }
        let flags = self.read_control_u32(cmd)?;
        let totlength = self.read_control_u32(cmd)?;
        let length = self.read_control_u32(cmd)?;
        let len = match code {
            TPM_SUCCESS => length as usize,
            TPM_RETRY => 0,
            _ => return Err(Error::ControlCmdFailed { cmd, code }),
        };
        if totlength != length || len > STATE_BLOB_MAX_SIZE {
            let mut left = len;
            while left > 0 {
                let n = left.min(4096);
                self.read_control(cmd, &mut [0; 4096][..n])?;
                left -= n;
            }
            return Err(Error::InvalidStateBlob(blob_type));
        }
        let mut data = vec![0; len];
        self.read_control(cmd, &mut data)?;
        Ok(StateBlob { flags, data })
    }

    fn set_state_blob(
        &mut self,
        blob_type: u32,
        blob: &StateBlob,
    ) -> Result<()> {
        let cmd = Commands::CmdSetStateBlob;
        let len = blob.data.len();
        if len > STATE_BLOB_MAX_SIZE {
            return Err(Error::InvalidStateBlob(blob_type));
        }
        if len == 0 {
            return Ok(());
        }
        let request = [cmd as u32, blob.flags, blob_type, len as u32];
        self.write_control_cmd(cmd, &be_bytes(&request))?;
        self.write_control_cmd(cmd, &blob.data)?;
        match self.read_control_u32(cmd)? {
            TPM_SUCCESS => Ok(()),
            code => Err(Error::ControlCmdFailed { cmd, code }),
        }
    }

    pub fn lock_storage(&mut self) -> Result<()> {
        if self.caps & PTM_CAP_LOCK_STORAGE == 0 {
            return Ok(());
        }
        let cmd = Commands::CmdLockStorage;
        self.write_control_cmd(
            cmd,
            &be_bytes(&[cmd as u32, LOCK_STORAGE_RETRIES]),
        )?;
        match self.read_control_u32(cmd)? {
            TPM_SUCCESS => Ok(()),
            code => Err(Error::ControlCmdFailed { cmd, code }),
        }
    }

    /// Returns the value of the TPM Establishment bit as defined by the
    /// TCG PC Client Platform TPM Profile (PTP) specification:
    ///   * `true`  - a TPM2_Startup from Locality 3 or 4 has occurred
    ///   * `false` - default state after a cold reset
    ///
    /// The value is cached on first successful query.
    pub fn get_established_bit(&mut self) -> bool {
        let mut est: PtmEst = PtmEst::new();

        if self.established_bit_cached {
            return self.established_bit;
        }

        if let Err(e) = self.run_control_cmd(
            Commands::CmdGetTpmEstablished,
            &mut est,
            0,
            2 * size_of::<u32>(),
        ) {
            error!("Failed to run CmdGetTpmEstablished control command: {e}");
            return false;
        }

        self.established_bit_cached = true;
        self.established_bit = est.resp.bit != 0;

        self.established_bit
    }

    /// Function to write to data socket and read the response from it
    fn deliver_request(&mut self, cmd: &mut BackendCmd) -> Result<()> {
        let isselftest = is_selftest(&cmd.buffer[0..cmd.input_len]);

        debug!(
            "Send cmd: {:02X?}  of len {:?} on data_ioc ",
            cmd.buffer, cmd.input_len
        );

        let mut data_socket = self
            .data_socket
            .as_ref()
            .ok_or(Error::DataSocketNotPrepared)?;
        data_socket
            .write_all(&cmd.buffer[..cmd.input_len])
            .map_err(Error::SendCommand)?;

        let output_len = data_socket
            .read(cmd.buffer)
            .map_err(Error::ReceiveResponse)?;
        debug!(
            "response = {:02X?} len = {:?} selftest = {:?}",
            cmd.buffer, output_len, isselftest
        );

        if isselftest && output_len < 10 {
            return Err(Error::SelfTestShortResponse(output_len));
        }

        Ok(())
    }

    /// Sends a command without waiting for its response.
    pub fn send_request(&mut self, cmd: &[u8]) -> Result<()> {
        let mut data_socket = self
            .data_socket
            .as_ref()
            .ok_or(Error::DataSocketNotPrepared)?;
        data_socket.write_all(cmd).map_err(Error::SendCommand)
    }

    /// Reads the part of a response that has arrived, without blocking.
    pub fn receive_response(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let mut data_socket = self
            .data_socket
            .as_ref()
            .ok_or(Error::DataSocketNotPrepared)?;
        match data_socket.read(buffer) {
            Ok(0) if !buffer.is_empty() => {
                Err(Error::ReceiveResponse(io::ErrorKind::UnexpectedEof.into()))
            }
            Ok(n) => Ok(n),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
            Err(e) => Err(Error::ReceiveResponse(e)),
        }
    }

    pub fn cancel_cmd(&mut self) -> Result<()> {
        let mut res: PtmResult = 0;

        // Check if emulator implements Cancel Cmd
        if (self.caps & PTM_CAP_CANCEL_TPM_CMD) != PTM_CAP_CANCEL_TPM_CMD {
            return Err(Error::CancelUnsupported);
        }
        self.run_control_cmd(
            Commands::CmdCancelTpmCmd,
            &mut res,
            0,
            size_of::<u32>(),
        )?;
        Ok(())
    }

    /// Configure buffersize to use while communicating with swtpm
    fn set_buffer_size(&mut self, wantedsize: usize) -> Result<usize> {
        let mut psbs: PtmSetBufferSize =
            PtmSetBufferSize::new(wantedsize as u32);

        self.stop_tpm()?;

        self.run_control_cmd(
            Commands::CmdSetBufferSize,
            &mut psbs,
            size_of::<u32>(),
            4 * size_of::<u32>(),
        )?;

        Ok(psbs.get_bufsize() as usize)
    }

    pub fn startup_tpm(
        &mut self,
        buffersize: usize,
        blobs: Option<&StateBlobs>,
    ) -> Result<()> {
        let mut init: PtmInit = PtmInit::new();

        if buffersize != 0 {
            let actual_size = self.set_buffer_size(buffersize)?;
            debug!("set tpm buffersize to {actual_size:?} during Startup");
        }

        if let Some(blobs) = blobs {
            if self.caps & PTM_CAP_SET_STATEBLOB == 0 {
                return Err(Error::RestoreNotSupported);
            }
            self.stop_tpm()?;
            self.set_state_blob(PTM_BLOB_TYPE_PERMANENT, &blobs.permanent)?;
            self.set_state_blob(PTM_BLOB_TYPE_VOLATILE, &blobs.volatile)?;
            self.set_state_blob(PTM_BLOB_TYPE_SAVESTATE, &blobs.savestate)?;
            init.init_flags = PTM_INIT_FLAG_DELETE_VOLATILE;
        }

        self.run_control_cmd(
            Commands::CmdInit,
            &mut init,
            size_of::<u32>(),
            size_of::<u32>(),
        )?;

        // The guest has already started the TPM, so no TPM2_Startup is sent.
        if blobs.is_none() {
            self.tpm2_startup_clear()?;
        }

        // Guest commands are answered with receive_response(), which must not
        // block.
        self.data_socket
            .as_ref()
            .ok_or(Error::DataSocketNotPrepared)?
            .set_nonblocking(true)
            .map_err(Error::PrepareDataFd)?;

        Ok(())
    }

    fn tpm2_startup_clear(&mut self) -> Result<()> {
        let mut buffer = TPM2_STARTUP_CLEAR;
        let mut cmd = BackendCmd {
            buffer: &mut buffer,
            input_len: TPM2_STARTUP_CLEAR.len(),
        };

        self.deliver_request(&mut cmd)?;

        let response_code =
            u32::from_be_bytes(*buffer[6..10].as_array().unwrap());
        if !startup_response_is_ok(response_code) {
            return Err(Error::StartupClearFailed(response_code));
        }

        Ok(())
    }

    fn stop_tpm(&mut self) -> Result<()> {
        let mut res: PtmResult = 0;

        self.run_control_cmd(Commands::CmdStop, &mut res, 0, size_of::<u32>())?;

        Ok(())
    }

    pub fn get_buffer_size(&mut self) -> usize {
        self.set_buffer_size(0).unwrap_or(TPM_CRB_BUFFER_MAX)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::io::OwnedFd;
    use std::os::unix::net::UnixListener;
    use std::thread;

    use vmm_sys_util::sock_ctrl_msg::ScmSocket;
    use vmm_sys_util::tempdir::TempDir;

    use super::Error::ControlCmdFailed;
    use super::Error::InvalidStateBlob;
    use super::*;

    fn fake_swtpm(caps: PtmCap) -> (Emulator, UnixStream, TempDir) {
        let dir = TempDir::new().unwrap();
        let path = dir.as_path().join("ctrl");
        let listener = UnixListener::bind(&path).unwrap();
        let mut control_socket = SocketDev::new();
        control_socket.connect(&path).unwrap();
        let (swtpm, _) = listener.accept().unwrap();
        let emulator = Emulator {
            caps,
            control_socket,
            data_socket: None,
            established_bit_cached: false,
            established_bit: false,
        };
        (emulator, swtpm, dir)
    }

    fn startup_after(delay: Duration) -> Result<()> {
        let (mut emulator, mut swtpm, _dir) = fake_swtpm(PTM_CAP_SET_DATAFD);
        swtpm.write_all(&be_bytes(&[TPM_SUCCESS])).unwrap();
        emulator.prepare_data_fd().unwrap();

        let tpm = thread::spawn(move || {
            let mut request = [0; 4];
            let (_, data_fd) = swtpm.recv_with_fd(&mut request).unwrap();
            assert_eq!(request, (Commands::CmdSetDatafd as u32).to_be_bytes());
            let mut data_socket =
                UnixStream::from(OwnedFd::from(data_fd.unwrap()));
            let mut cmd = [0; TPM2_STARTUP_CLEAR.len()];
            data_socket.read_exact(&mut cmd).unwrap();
            assert_eq!(cmd, TPM2_STARTUP_CLEAR);
            thread::sleep(delay);
            // TPM_ST_NO_SESSIONS, responseSize 10, TPM_RC_SUCCESS
            data_socket
                .write_all(&[0x80, 0x01, 0, 0, 0, 0x0a, 0, 0, 0, 0])
                .unwrap();
        });

        let result = emulator.tpm2_startup_clear();
        tpm.join().unwrap();
        result
    }

    #[test]
    fn test_startup_through_data_fd() {
        startup_after(Duration::ZERO).unwrap();
    }

    #[test]
    fn test_startup_waits_for_slow_tpm() {
        startup_after(Duration::from_millis(500)).unwrap();
    }

    #[test]
    fn test_get_state_blob_replies() {
        let (mut emulator, mut swtpm, _dir) = fake_swtpm(PTM_CAP_GET_STATEBLOB);

        let replies = [
            be_bytes(&[0x9, 0, 3, 3]),
            be_bytes(&[TPM_BAD_ORDINAL]),
            [be_bytes(&[TPM_SUCCESS, 0, 4, 2]), vec![7; 2]].concat(),
            [be_bytes(&[TPM_SUCCESS, 0, 3, 3]), vec![1, 2, 3]].concat(),
            be_bytes(&[TPM_RETRY, 0, 0, 0]),
        ];
        swtpm.write_all(&replies.concat()).unwrap();

        let mut get = |blob_type| {
            emulator.get_state_blob(blob_type).map(|blob| blob.data)
        };
        assert!(matches!(get(1), Err(ControlCmdFailed { code: 0x9, .. })));
        assert!(matches!(get(1), Err(ControlCmdFailed { code: 0xa, .. })));
        assert!(matches!(get(1), Err(InvalidStateBlob(1))));
        assert_eq!(get(2).unwrap(), [1, 2, 3]);
        assert!(get(3).unwrap().is_empty());
    }

    #[test]
    fn test_set_state_blob_and_lock_storage() {
        let (mut emulator, mut swtpm, _dir) = fake_swtpm(PTM_CAP_SET_STATEBLOB);
        emulator.lock_storage().unwrap();
        emulator.caps |= PTM_CAP_LOCK_STORAGE;
        swtpm.write_all(&be_bytes(&[TPM_SUCCESS, 0x9])).unwrap();

        let empty = StateBlob {
            flags: 0,
            data: Vec::new(),
        };
        let blob = StateBlob {
            flags: 1,
            data: vec![1, 2, 3],
        };
        emulator.set_state_blob(3, &empty).unwrap();
        emulator.set_state_blob(2, &blob).unwrap();
        let locked = emulator.lock_storage();
        assert!(matches!(locked, Err(ControlCmdFailed { code: 0x9, .. })));

        let set = be_bytes(&[Commands::CmdSetStateBlob as u32, 1, 2, 3]);
        let lock =
            be_bytes(&[Commands::CmdLockStorage as u32, LOCK_STORAGE_RETRIES]);
        let expected = [set, vec![1, 2, 3], lock].concat();
        let mut sent = vec![0; expected.len()];
        swtpm.read_exact(&mut sent).unwrap();
        assert_eq!(sent, expected);
    }

    #[test]
    fn test_startup_response_accepts_success_and_initialized() {
        assert!(startup_response_is_ok(TPM_SUCCESS));
        assert!(startup_response_is_ok(TPM_RC_INITIALIZE));
    }

    #[test]
    fn test_startup_response_rejects_other_errors() {
        assert!(!startup_response_is_ok(0x101));
    }
}
