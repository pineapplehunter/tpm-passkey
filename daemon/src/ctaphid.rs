use std::{
    collections::HashSet,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use crate::{ctap2, hid::REPORT_SIZE, store};

pub const BROADCAST_CID: u32 = 0xffff_ffff;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CtapHidCommand {
    Ping = 0x01,
    Init = 0x06,
    Wink = 0x08,
    Cbor = 0x10,
    Cancel = 0x11,
    Keepalive = 0x3b,
    Error = 0x3f,
}

impl CtapHidCommand {
    fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Ping),
            0x06 => Some(Self::Init),
            0x08 => Some(Self::Wink),
            0x10 => Some(Self::Cbor),
            0x11 => Some(Self::Cancel),
            0x3b => Some(Self::Keepalive),
            0x3f => Some(Self::Error),
            _ => None,
        }
    }

    fn byte(self) -> u8 {
        self as u8
    }
}

const TYPE_INIT: u8 = 0x80;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum CtapHidError {
    Command = 0x01,
    Length = 0x03,
    Seq = 0x04,
    Timeout = 0x05,
    Busy = 0x06,
    Channel = 0x0b,
    Other = 0x7f,
}

const CAPABILITY_CBOR: u8 = 0x04;
const CAPABILITY_NMSG: u8 = 0x08;

const MAX_PAYLOAD_SIZE: usize = (REPORT_SIZE - 7) + 128 * (REPORT_SIZE - 5);
const ASSEMBLY_TIMEOUT: Duration = Duration::from_secs(3);
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(60);
// One stalled/abandoned command and one successor; never accumulate HID work.
const MAX_OUTSTANDING_CBOR: usize = 2;
const KEEPALIVE_INTERVAL: Duration = Duration::from_millis(100);
const KEEPALIVE_PROCESSING: u8 = 1;

pub struct PacketHandler {
    device_created_at: Option<Instant>,
    pending: Option<PendingRequest>,
    processing: Option<ProcessingRequest>,
    allocated_channels: HashSet<u32>,
    next_cid: u32,
    next_transaction_id: u64,
    worker_tx: mpsc::Sender<WorkerCommand>,
    worker_rx: mpsc::Receiver<WorkerResult>,
    outstanding_cbor: usize,
    last_cbor_cid: Option<u32>,
}

impl Drop for PacketHandler {
    fn drop(&mut self) {
        if let Some(processing) = &self.processing {
            processing.cancelled.store(true, Ordering::SeqCst);
        }
        // The NV management endpoint may still own a sender.
        let _ = self.worker_tx.send(WorkerCommand::Shutdown);
    }
}

impl Default for PacketHandler {
    fn default() -> Self {
        Self::new(store::dev_store_dir(), None)
    }
}

#[derive(Debug)]
struct PendingRequest {
    cid: u32,
    command: CtapHidCommand,
    expected_len: usize,
    payload: Vec<u8>,
    next_sequence: u8,
    started_at: Instant,
}

struct ProcessingRequest {
    deadline: Instant,
    id: u64,
    cid: u32,
    cancelled: Arc<AtomicBool>,
    status: Arc<AtomicU8>,
    last_keepalive: Instant,
    last_keepalive_status: u8,
}

pub(crate) enum WorkerCommand {
    Manage {
        request: crate::management::ManagementRequest,
        deadline: Instant,
        reply: mpsc::Sender<color_eyre::Result<crate::management::ManagementResponse>>,
    },
    Cbor {
        id: u64,
        cid: u32,
        channel_changed: bool,
        payload: Vec<u8>,
        deadline: Instant,
        reset_window_open: bool,
        cancelled: Arc<AtomicBool>,
        status: Arc<AtomicU8>,
    },
    CancelState,
    Shutdown,
    Tpm {
        command: crate::ctap2::TpmCommand,
        response: mpsc::Sender<crate::ctap2::TpmCmdResult>,
    },
}

struct WorkerResult {
    id: u64,
    cid: u32,
    payload: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PacketOutcome {
    NeedMore,
    Processing,
    Ignored,
    Response(Response),
}

impl PacketHandler {
    pub fn new(store_dir: PathBuf, tpm_path: Option<PathBuf>) -> Self {
        Self::new_with_user_approval(
            store_dir,
            tpm_path,
            Box::new(crate::approval::SystemApproval),
        )
    }

    pub fn new_with_user_approval(
        store_dir: PathBuf,
        tpm_path: Option<PathBuf>,
        approval: Box<dyn crate::approval::UserApproval>,
    ) -> Self {
        Self::spawn(move |_| {
            Some(ctap2::Authenticator::new_with_approval(
                store_dir, tpm_path, approval,
            ))
        })
    }

    pub fn start_nv(
        namespace: store::nv_namespace::NvNamespace,
        path: PathBuf,
    ) -> color_eyre::Result<(Self, crate::bus::BusApproval)> {
        let (started, ready) = mpsc::channel();
        let handler = Self::spawn(move |commands| {
            let result: color_eyre::Result<_> = (|| {
                let tpm = crate::tpm::Tpm::open(&path, None)?;
                // SystemApproval always denies. No command loop or endpoint exists
                // until recovery succeeds, and dispatch uses only the real agent.
                let mut auth = ctap2::Authenticator::new_with_nv_namespace(
                    namespace,
                    tpm,
                    Box::new(crate::approval::SystemApproval),
                )?;
                let approval = crate::bus::start_for(crate::bus::ManagementBackend::Nv(commands))?;
                auth.approval = Box::new(approval.clone());
                Ok((auth, approval))
            })();
            match result {
                Ok((auth, approval)) => started.send(Ok(approval)).ok().map(|_| auth),
                Err(error) => {
                    let _ = started.send(Err(error));
                    None
                }
            }
        });
        Ok((handler, ready.recv()??))
    }

    fn spawn(
        init: impl FnOnce(mpsc::Sender<WorkerCommand>) -> Option<ctap2::Authenticator> + Send + 'static,
    ) -> Self {
        let (worker_tx, command_rx) = mpsc::channel();
        let startup_tx = worker_tx.clone();
        let (result_tx, worker_rx) = mpsc::channel();
        thread::spawn(move || {
            let Some(mut authenticator) = init(startup_tx) else {
                return;
            };
            while let Ok(command) = command_rx.recv() {
                match command {
                    WorkerCommand::Cbor {
                        id,
                        cid,
                        channel_changed,
                        payload,
                        deadline,
                        reset_window_open,
                        cancelled,
                        status,
                    } => {
                        if channel_changed {
                            authenticator.discard_continuations();
                        }
                        let payload = authenticator.handle_cbor_controlled(
                            &payload,
                            cancelled,
                            status,
                            reset_window_open,
                            deadline,
                        );
                        if result_tx.send(WorkerResult { id, cid, payload }).is_err() {
                            break;
                        }
                    }
                    WorkerCommand::Manage {
                        request,
                        deadline,
                        reply,
                    } => {
                        let result = if Instant::now() >= deadline {
                            Err(crate::management::ManagementError::Timeout.into())
                        } else {
                            authenticator.with_nv_management(|ns, tpm| {
                                Ok(crate::management::dispatch_nv_until(
                                    ns, tpm, &request, deadline,
                                ))
                            })
                        };
                        let _ = reply.send(result);
                    }
                    WorkerCommand::Shutdown => break,
                    WorkerCommand::CancelState => authenticator.cancel_pending(),
                    WorkerCommand::Tpm { command, response } => {
                        // Management can change a credential's authorization policy.
                        authenticator.discard_continuations();
                        let result = authenticator.handle_tpm_command(command).map_err(|error| {
                            crate::management::ManagementError::from_report(&error)
                        });
                        let _ = response.send(result);
                    }
                }
            }
        });

        Self {
            device_created_at: None,
            pending: None,
            processing: None,
            allocated_channels: HashSet::new(),
            next_cid: 1,
            next_transaction_id: 1,
            worker_tx,
            worker_rx,
            outstanding_cbor: 0,
            last_cbor_cid: None,
        }
    }

    pub fn queue_tpm_command(
        &self,
        command: crate::ctap2::TpmCommand,
        response: mpsc::Sender<crate::ctap2::TpmCmdResult>,
    ) {
        if self
            .worker_tx
            .send(WorkerCommand::Tpm { command, response })
            .is_err()
        {
            log::error!("authenticator worker stopped before TPM command was queued");
        }
    }

    /// Bind this handler to one successful UHID creation. Neither INIT nor
    /// reopening the same HID device starts another reset window.
    pub fn device_created(&mut self, at: Instant) {
        self.device_created_at.get_or_insert(at);
    }

    /// Expire the previous transaction before interpreting the incoming CID.
    /// A packet may therefore yield both a timeout and its own response.
    pub fn receive_at(
        &mut self,
        report: &[u8],
        now: Instant,
    ) -> impl Iterator<Item = PacketOutcome> {
        let expired = self.expire_at(now).map(PacketOutcome::Response);
        expired
            .into_iter()
            .chain(self.handle_packet_at(report, now))
    }

    fn handle_packet(&mut self, report: &[u8]) -> Option<PacketOutcome> {
        self.handle_packet_at(report, Instant::now())
    }

    fn handle_packet_at(&mut self, report: &[u8], received_at: Instant) -> Option<PacketOutcome> {
        if report.len() != REPORT_SIZE {
            return None;
        }

        let cid = u32::from_be_bytes(report[0..4].try_into().expect("fixed cid slice"));
        let packet_type = report[4];

        if packet_type & TYPE_INIT != 0 {
            self.handle_init_packet(cid, packet_type & !TYPE_INIT, report, received_at)
        } else {
            self.handle_continuation_packet(cid, packet_type, report, received_at)
        }
    }

    fn handle_init_packet(
        &mut self,
        cid: u32,
        command_id: u8,
        report: &[u8],
        received_at: Instant,
    ) -> Option<PacketOutcome> {
        let payload_len = u16::from_be_bytes([report[5], report[6]]) as usize;
        let Some(command) = CtapHidCommand::from_byte(command_id) else {
            return Some(PacketOutcome::Response(error(cid, CtapHidError::Command)));
        };
        if command == CtapHidCommand::Cancel {
            if !self.allocated_channels.contains(&cid) {
                return Some(PacketOutcome::Ignored);
            }
            return Some(self.cancel(cid, payload_len));
        }
        let channel_is_valid = match command {
            CtapHidCommand::Init => cid == BROADCAST_CID || self.allocated_channels.contains(&cid),
            _ => cid != BROADCAST_CID && self.allocated_channels.contains(&cid),
        };
        if cid == 0 || !channel_is_valid {
            return Some(PacketOutcome::Response(error(cid, CtapHidError::Channel)));
        }
        if command == CtapHidCommand::Init && payload_len != 8 {
            return Some(PacketOutcome::Response(error(cid, CtapHidError::Length)));
        }
        if payload_len > MAX_PAYLOAD_SIZE {
            self.abort_incomplete(cid);
            return Some(PacketOutcome::Response(error(cid, CtapHidError::Length)));
        }
        if command == CtapHidCommand::Init && self.active_cid() == Some(cid) {
            self.abort_transaction(cid);
        } else if self.active_cid().is_some() {
            return Some(PacketOutcome::Response(error(cid, CtapHidError::Busy)));
        } else if command == CtapHidCommand::Init && cid != BROADCAST_CID {
            // Resynchronize only the named CID, including an idle ceremony.
            self.clear_worker_state(cid);
        }

        let first_len = payload_len.min(REPORT_SIZE - 7);
        let mut payload = Vec::with_capacity(payload_len);
        payload.extend_from_slice(&report[7..7 + first_len]);

        if payload.len() == payload_len {
            return Some(self.dispatch(cid, command, &payload, received_at, received_at));
        }

        self.pending = Some(PendingRequest {
            cid,
            command,
            expected_len: payload_len,
            payload,
            next_sequence: 0,
            started_at: received_at,
        });
        Some(PacketOutcome::NeedMore)
    }

    fn handle_continuation_packet(
        &mut self,
        cid: u32,
        sequence: u8,
        report: &[u8],
        received_at: Instant,
    ) -> Option<PacketOutcome> {
        // Continuations without a matching initialization packet are spurious,
        // even if their CID was never allocated (CTAP section 11.2.5.4).
        let Some(pending) = self.pending.as_mut() else {
            return Some(PacketOutcome::Ignored);
        };
        if pending.cid != cid {
            return Some(PacketOutcome::Ignored);
        }
        if pending.next_sequence != sequence {
            self.pending = None;
            return Some(PacketOutcome::Response(error(cid, CtapHidError::Seq)));
        }

        let remaining = pending.expected_len - pending.payload.len();
        let chunk_len = remaining.min(REPORT_SIZE - 5);
        pending.payload.extend_from_slice(&report[5..5 + chunk_len]);

        if pending.payload.len() == pending.expected_len {
            let pending = self.pending.take().expect("pending request");
            Some(self.dispatch(
                pending.cid,
                pending.command,
                &pending.payload,
                pending.started_at,
                received_at,
            ))
        } else {
            pending.next_sequence += 1;
            Some(PacketOutcome::NeedMore)
        }
    }

    fn dispatch(
        &mut self,
        cid: u32,
        command: CtapHidCommand,
        payload: &[u8],
        started_at: Instant,
        received_at: Instant,
    ) -> PacketOutcome {
        log::debug!(
            "ctaphid request cid={cid:#010x} command={} payload_len={}",
            command_name(command),
            payload.len()
        );
        let response = match command {
            CtapHidCommand::Init => {
                let allocated_cid = if cid == BROADCAST_CID {
                    while self.next_cid == 0
                        || self.next_cid == BROADCAST_CID
                        || self.allocated_channels.contains(&self.next_cid)
                    {
                        self.next_cid = self.next_cid.wrapping_add(1).max(1);
                    }
                    let allocated = self.next_cid;
                    self.next_cid = self.next_cid.wrapping_add(1).max(1);
                    self.allocated_channels.insert(allocated);
                    allocated
                } else {
                    cid
                };
                handle_init(cid, allocated_cid, payload)
            }
            CtapHidCommand::Ping => Response {
                cid,
                command: CtapHidCommand::Ping,
                payload: payload.to_vec(),
            },
            // There is no visible/audible identification mechanism. Do not
            // advertise or acknowledge this optional command as implemented.
            CtapHidCommand::Wink => error(cid, CtapHidError::Command),
            CtapHidCommand::Cbor => {
                return self.queue_cbor(
                    cid,
                    payload,
                    received_at,
                    started_at + TRANSACTION_TIMEOUT,
                );
            }
            CtapHidCommand::Cancel => return self.cancel(cid, payload.len()),
            CtapHidCommand::Keepalive | CtapHidCommand::Error => error(cid, CtapHidError::Command),
        };
        PacketOutcome::Response(response)
    }

    fn active_cid(&self) -> Option<u32> {
        self.pending
            .as_ref()
            .map(|pending| pending.cid)
            .or_else(|| self.processing.as_ref().map(|processing| processing.cid))
    }

    fn abort_incomplete(&mut self, cid: u32) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.cid == cid)
        {
            self.pending = None;
        }
    }

    fn abort_transaction(&mut self, cid: u32) {
        self.pending = None;
        if let Some(processing) = self.processing.take() {
            processing.cancelled.store(true, Ordering::SeqCst);
        }
        self.clear_worker_state(cid);
    }

    fn clear_worker_state(&mut self, cid: u32) {
        // FIFO fence before the next CBOR. Duplicate INIT/CANCEL needs no new work.
        if self.last_cbor_cid == Some(cid) {
            let _ = self.worker_tx.send(WorkerCommand::CancelState);
            self.last_cbor_cid = None;
        }
    }

    fn cancel(&mut self, cid: u32, payload_len: usize) -> PacketOutcome {
        // CANCEL on an inactive CID must be ignored, not answered, regardless
        // of whether a different channel has a transaction in progress.
        if !self
            .processing
            .as_ref()
            .is_some_and(|request| request.cid == cid)
        {
            return PacketOutcome::Ignored;
        }
        if payload_len != 0 {
            // Even malformed CANCEL messages must not receive a direct reply.
            return PacketOutcome::Ignored;
        }
        if let Some(processing) = self
            .processing
            .as_ref()
            .filter(|processing| processing.cid == cid)
        {
            processing.cancelled.store(true, Ordering::SeqCst);
            self.clear_worker_state(cid);
        }
        PacketOutcome::Ignored
    }

    fn queue_cbor(
        &mut self,
        cid: u32,
        payload: &[u8],
        received_at: Instant,
        deadline: Instant,
    ) -> PacketOutcome {
        // A CBOR transport request includes at least the CTAP command byte.
        if payload.is_empty() {
            return PacketOutcome::Response(error(cid, CtapHidError::Length));
        }
        if self.outstanding_cbor >= MAX_OUTSTANDING_CBOR {
            return PacketOutcome::Response(error(cid, CtapHidError::Busy));
        }
        let id = self.next_transaction_id;
        self.next_transaction_id = self.next_transaction_id.wrapping_add(1).max(1);
        let cancelled = Arc::new(AtomicBool::new(false));
        let status = Arc::new(AtomicU8::new(KEEPALIVE_PROCESSING));
        if self
            .worker_tx
            .send(WorkerCommand::Cbor {
                id,
                cid,
                channel_changed: self.last_cbor_cid != Some(cid),
                payload: payload.to_vec(),
                deadline,
                reset_window_open: self
                    .device_created_at
                    .is_some_and(|start| ctap2::in_reset_window(start, received_at)),
                cancelled: cancelled.clone(),
                status: status.clone(),
            })
            .is_err()
        {
            return PacketOutcome::Response(error(cid, CtapHidError::Other));
        }
        self.outstanding_cbor += 1;
        self.last_cbor_cid = Some(cid);
        self.processing = Some(ProcessingRequest {
            deadline,
            id,
            cid,
            cancelled,
            status,
            last_keepalive: Instant::now(),
            last_keepalive_status: KEEPALIVE_PROCESSING,
        });
        PacketOutcome::Processing
    }

    fn expire_at(&mut self, now: Instant) -> Option<Response> {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| now >= p.started_at + ASSEMBLY_TIMEOUT)
        {
            return Some(error(self.pending.take()?.cid, CtapHidError::Timeout));
        }
        if let Some(p) = &self.processing
            && now >= p.deadline
        {
            let cid = p.cid;
            self.abort_transaction(cid);
            return Some(error(cid, CtapHidError::Timeout));
        }
        None
    }

    pub fn poll(&mut self) -> color_eyre::Result<Option<PacketOutcome>> {
        let now = loop {
            let result = self.worker_rx.try_recv();
            if result.is_ok() {
                self.outstanding_cbor -= 1;
            }
            // Sample the deadline *after* observing the result, before accepting
            // it or issuing another keepalive. Expiry wins even with a ready result.
            let now = Instant::now();
            if let Some(response) = self.expire_at(now) {
                return Ok(Some(PacketOutcome::Response(response)));
            }
            let result = match result {
                Ok(result) => result,
                Err(mpsc::TryRecvError::Empty) => break now,
                Err(mpsc::TryRecvError::Disconnected) => {
                    color_eyre::eyre::bail!("authenticator worker stopped")
                }
            };
            if let Some(processing) = self
                .processing
                .as_ref()
                .filter(|processing| processing.id == result.id)
            {
                let payload = if processing.cancelled.load(Ordering::SeqCst) {
                    vec![0x2d]
                } else {
                    result.payload
                };
                self.processing = None;
                return Ok(Some(PacketOutcome::Response(Response {
                    cid: result.cid,
                    command: CtapHidCommand::Cbor,
                    payload,
                })));
            }
        };

        let Some(processing) = self.processing.as_mut() else {
            return Ok(None);
        };
        let status = processing.status.load(Ordering::SeqCst);
        if status != processing.last_keepalive_status
            || now.saturating_duration_since(processing.last_keepalive) >= KEEPALIVE_INTERVAL
        {
            processing.last_keepalive = now;
            processing.last_keepalive_status = status;
            return Ok(Some(PacketOutcome::Response(Response {
                cid: processing.cid,
                command: CtapHidCommand::Keepalive,
                payload: vec![status],
            })));
        }
        Ok(None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub cid: u32,
    pub command: CtapHidCommand,
    pub payload: Vec<u8>,
}

impl Response {
    pub fn packets(&self) -> Vec<[u8; REPORT_SIZE]> {
        encode_message(self.cid, self.command, &self.payload)
    }
}

pub fn handle_packet(report: &[u8]) -> Option<Response> {
    let mut handler = PacketHandler::default();
    match handler.handle_packet(report) {
        Some(PacketOutcome::Response(response)) => Some(response),
        Some(PacketOutcome::NeedMore | PacketOutcome::Processing | PacketOutcome::Ignored)
        | None => None,
    }
}

pub fn describe_report(report: &[u8]) -> String {
    if report.len() != REPORT_SIZE {
        return format!("invalid-size len={}", report.len());
    }

    let cid = u32::from_be_bytes(report[0..4].try_into().expect("fixed cid slice"));
    let packet_type = report[4];
    if packet_type & TYPE_INIT != 0 {
        let payload_len = u16::from_be_bytes([report[5], report[6]]) as usize;
        let cmd_byte = packet_type & !TYPE_INIT;
        let cmd_name = CtapHidCommand::from_byte(cmd_byte)
            .map(command_name)
            .unwrap_or("UNKNOWN");
        format!("init cid={cid:#010x} cmd={cmd_name}({cmd_byte:#04x}) payload_len={payload_len}",)
    } else {
        format!("cont cid={cid:#010x} seq={packet_type}")
    }
}

pub fn command_name(command: CtapHidCommand) -> &'static str {
    match command {
        CtapHidCommand::Ping => "PING",
        CtapHidCommand::Init => "INIT",
        CtapHidCommand::Wink => "WINK",
        CtapHidCommand::Cbor => "CBOR",
        CtapHidCommand::Cancel => "CANCEL",
        CtapHidCommand::Keepalive => "KEEPALIVE",
        CtapHidCommand::Error => "ERROR",
    }
}

fn handle_init(cid: u32, allocated_cid: u32, payload: &[u8]) -> Response {
    if payload.len() != 8 {
        return error(cid, CtapHidError::Length);
    }

    let mut response = Vec::with_capacity(17);
    response.extend_from_slice(payload);
    response.extend_from_slice(&allocated_cid.to_be_bytes());
    response.push(2); // CTAPHID protocol version.
    response.extend_from_slice(&[0, 1, 0]);
    response.push(CAPABILITY_CBOR | CAPABILITY_NMSG);

    Response {
        cid,
        command: CtapHidCommand::Init,
        payload: response,
    }
}

fn error(cid: u32, code: CtapHidError) -> Response {
    log::debug!(
        "ctaphid error cid={cid:#010x} code={code:?} value={:#04x}",
        code as u8
    );
    Response {
        cid,
        command: CtapHidCommand::Error,
        payload: vec![code as u8],
    }
}

fn encode_message(cid: u32, command: CtapHidCommand, payload: &[u8]) -> Vec<[u8; REPORT_SIZE]> {
    let mut packets = Vec::new();
    let mut first = [0u8; REPORT_SIZE];
    first[0..4].copy_from_slice(&cid.to_be_bytes());
    first[4] = command.byte() | TYPE_INIT;
    first[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());

    let first_len = payload.len().min(REPORT_SIZE - 7);
    first[7..7 + first_len].copy_from_slice(&payload[..first_len]);
    packets.push(first);

    let mut offset = first_len;
    let mut sequence = 0u8;
    while offset < payload.len() {
        let mut continuation = [0u8; REPORT_SIZE];
        continuation[0..4].copy_from_slice(&cid.to_be_bytes());
        continuation[4] = sequence;
        let chunk_len = (payload.len() - offset).min(REPORT_SIZE - 5);
        continuation[5..5 + chunk_len].copy_from_slice(&payload[offset..offset + chunk_len]);
        packets.push(continuation);
        offset += chunk_len;
        sequence = sequence.wrapping_add(1);
    }

    packets
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command_packet(cid: u32, command: CtapHidCommand, payload: &[u8]) -> [u8; REPORT_SIZE] {
        let mut packet = [0u8; REPORT_SIZE];
        packet[0..4].copy_from_slice(&cid.to_be_bytes());
        packet[4] = command.byte() | TYPE_INIT;
        packet[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let first_len = payload.len().min(REPORT_SIZE - 7);
        packet[7..7 + first_len].copy_from_slice(&payload[..first_len]);
        packet
    }

    fn init_packet() -> [u8; REPORT_SIZE] {
        command_packet(BROADCAST_CID, CtapHidCommand::Init, b"12345678")
    }

    fn allocate_channel(handler: &mut PacketHandler) -> u32 {
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&init_packet()) else {
            panic!("expected INIT response");
        };
        u32::from_be_bytes(response.payload[8..12].try_into().expect("allocated CID"))
    }

    fn assert_error(response: Response, cid: u32, expected: CtapHidError) {
        assert_eq!(response.cid, cid);
        assert_eq!(response.command, CtapHidCommand::Error);
        assert_eq!(response.payload, vec![expected as u8]);
    }

    #[test]
    fn init_allocates_channel() {
        let response = handle_packet(&init_packet()).expect("response");
        assert_eq!(response.command, CtapHidCommand::Init);
        assert_eq!(&response.payload[0..8], b"12345678");
        assert_eq!(&response.payload[8..12], &1u32.to_be_bytes());
        assert_eq!(response.payload[12], 2);
        assert_eq!(response.payload[16], CAPABILITY_CBOR | CAPABILITY_NMSG);
    }

    #[test]
    fn reset_window_uses_receipt_before_worker_queue_delay() {
        for (millis, expected) in [(9_999, 0x27), (10_001, 0x30)] {
            let (release, gate) = mpsc::channel();
            let store =
                std::env::temp_dir().join(format!("ctaphid-reset-{}-{millis}", std::process::id()));
            let dir = store.clone();
            let mut handler = PacketHandler::spawn(move |_| {
                gate.recv().ok()?;
                // A timely request still needs consent: SystemApproval refuses.
                Some(ctap2::Authenticator::new(dir, None))
            });
            let start = Instant::now() - Duration::from_secs(20);
            handler.device_created(start);
            let cid = allocate_channel(&mut handler);
            let reset = command_packet(cid, CtapHidCommand::Cbor, &[0x07]);
            // Resynchronize while a timely reset is still queued. Cancellation
            // must reach that transaction only, not donate its window to the next.
            handler.handle_packet_at(&reset, start + Duration::from_secs(1));
            let init = command_packet(cid, CtapHidCommand::Init, b"12345678");
            handler.handle_packet_at(&init, start + Duration::from_secs(2));
            let receipt = start + Duration::from_millis(millis);
            assert_eq!(
                handler.handle_packet_at(&reset, receipt),
                Some(PacketOutcome::Processing)
            );
            // Dispatch happens after the window, on a newly constructed worker.
            release.send(()).unwrap();
            assert_eq!(
                handler
                    .worker_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .payload,
                [0x2d]
            );
            assert_eq!(
                handler
                    .worker_rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap()
                    .payload,
                [expected]
            );
            drop(handler);
            let _ = std::fs::remove_dir_all(store);
        }
    }

    #[test]
    fn reset_window_belongs_only_to_completed_cbor_messages() {
        let mut handler = PacketHandler::default();
        let (tx, rx) = mpsc::channel();
        handler.worker_tx = tx;
        let start = Instant::now();
        let early = start + Duration::from_millis(9999);
        let late = start + Duration::from_millis(10001);
        let cid = allocate_channel(&mut handler);
        let reset = command_packet(cid, CtapHidCommand::Cbor, &[7]);
        handler.handle_packet_at(&reset, early);
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerCommand::Cbor {
                reset_window_open: false,
                ..
            })
        ));
        handler.abort_transaction(cid);
        assert!(matches!(rx.try_recv(), Ok(WorkerCommand::CancelState)));

        handler.device_created(start);
        handler.device_created(early); // cannot extend this enumeration
        let first = command_packet(cid, CtapHidCommand::Cbor, &[7; REPORT_SIZE]);
        let mut continuation = [0; REPORT_SIZE];
        continuation[..4].copy_from_slice(&cid.to_be_bytes());
        handler.handle_packet_at(&command_packet(cid, CtapHidCommand::Cbor, &[]), early);
        handler.handle_packet_at(
            &command_packet(BROADCAST_CID, CtapHidCommand::Cbor, &[7]),
            early,
        );
        handler.handle_packet_at(&continuation, early);
        handler.handle_packet_at(&first, early);
        handler.handle_packet_at(&reset, early); // busy
        assert!(rx.try_recv().is_err());
        handler.handle_packet_at(&continuation, late);
        assert!(matches!(
            rx.try_recv(),
            Ok(WorkerCommand::Cbor {
                reset_window_open: false,
                ..
            })
        ));
    }

    #[test]
    fn shutdown_cancels_queued_cbor_even_with_another_sender_alive() {
        let mut handler = PacketHandler::default();
        let (tx, rx) = mpsc::channel();
        handler.worker_tx = tx.clone();
        let cid = allocate_channel(&mut handler);
        handler.handle_packet(&command_packet(cid, CtapHidCommand::Cbor, &[7]));
        drop(handler);
        let Ok(WorkerCommand::Cbor { cancelled, .. }) = rx.try_recv() else {
            panic!("expected CBOR");
        };
        assert!(cancelled.load(Ordering::SeqCst));
        assert!(matches!(rx.try_recv(), Ok(WorkerCommand::Shutdown)));
        drop(tx);
    }

    #[test]
    fn worker_initialization_failure_is_reported() {
        let mut handler = PacketHandler::spawn(|_| None);
        // Wait for the worker's result sender (not merely init) to drop.
        assert!(
            handler
                .worker_rx
                .recv_timeout(Duration::from_secs(5))
                .is_err_and(|e| e == mpsc::RecvTimeoutError::Disconnected)
        );
        assert!(handler.poll().is_err());
    }

    #[test]
    fn continuation_packets_are_assembled() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let payload = vec![0xaa; 100];

        let mut first = [0u8; REPORT_SIZE];
        first[0..4].copy_from_slice(&cid.to_be_bytes());
        first[4] = CtapHidCommand::Ping.byte() | TYPE_INIT;
        first[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        first[7..].copy_from_slice(&payload[..REPORT_SIZE - 7]);

        let mut second = [0u8; REPORT_SIZE];
        second[0..4].copy_from_slice(&cid.to_be_bytes());
        second[4] = 0;
        second[5..5 + payload.len() - (REPORT_SIZE - 7)]
            .copy_from_slice(&payload[REPORT_SIZE - 7..]);

        assert_eq!(handler.handle_packet(&first), Some(PacketOutcome::NeedMore));
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&second) else {
            panic!("expected response");
        };
        assert_eq!(response.command, CtapHidCommand::Ping);
        assert_eq!(response.payload, payload);
    }

    #[test]
    fn ping_echoes_payload() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let packet = command_packet(cid, CtapHidCommand::Ping, b"abc");

        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
            panic!("expected PING response");
        };
        assert_eq!(response.cid, cid);
        assert_eq!(response.command, CtapHidCommand::Ping);
        assert_eq!(response.payload, b"abc");
    }

    #[test]
    fn init_allocates_distinct_non_reserved_channels() {
        let mut handler = PacketHandler::default();
        let first = allocate_channel(&mut handler);
        let second = allocate_channel(&mut handler);
        assert_ne!(first, second);
        assert_ne!(first, 0);
        assert_ne!(first, BROADCAST_CID);
    }

    #[test]
    fn init_requires_an_eight_byte_nonce() {
        let mut handler = PacketHandler::default();
        let packet = command_packet(BROADCAST_CID, CtapHidCommand::Init, b"short");
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
            panic!("expected error response");
        };
        assert_error(response, BROADCAST_CID, CtapHidError::Length);
    }

    #[test]
    fn non_init_commands_reject_reserved_or_unallocated_channels() {
        let mut handler = PacketHandler::default();
        for cid in [0, 42, BROADCAST_CID] {
            let packet = command_packet(cid, CtapHidCommand::Ping, b"");
            let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
                panic!("expected error response");
            };
            assert_error(response, cid, CtapHidError::Channel);
        }
    }

    #[test]
    fn unknown_command_returns_invalid_command() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let mut packet = command_packet(cid, CtapHidCommand::Ping, b"");
        packet[4] = TYPE_INIT | 0x7e;
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
            panic!("expected error response");
        };
        assert_error(response, cid, CtapHidError::Command);
    }

    #[test]
    fn oversized_request_returns_invalid_length() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let mut packet = command_packet(cid, CtapHidCommand::Ping, b"");
        packet[5..7].copy_from_slice(&((MAX_PAYLOAD_SIZE + 1) as u16).to_be_bytes());
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
            panic!("expected error response");
        };
        assert_error(response, cid, CtapHidError::Length);
    }

    #[test]
    fn invalid_continuation_sequence_aborts_request() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let first = command_packet(cid, CtapHidCommand::Ping, &[0xaa; REPORT_SIZE]);
        assert_eq!(handler.handle_packet(&first), Some(PacketOutcome::NeedMore));

        let mut continuation = [0u8; REPORT_SIZE];
        continuation[0..4].copy_from_slice(&cid.to_be_bytes());
        continuation[4] = 1;
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&continuation) else {
            panic!("expected sequence error");
        };
        assert_error(response, cid, CtapHidError::Seq);

        continuation[4] = 0;
        assert_eq!(
            handler.handle_packet(&continuation),
            Some(PacketOutcome::Ignored),
            "spurious continuations are ignored after the request is aborted"
        );
    }

    #[test]
    fn transactions_are_global_and_init_resynchronizes_the_active_channel() {
        let mut handler = PacketHandler::default();
        let active_cid = allocate_channel(&mut handler);
        let other_cid = allocate_channel(&mut handler);
        let partial = command_packet(active_cid, CtapHidCommand::Ping, &[0xaa; REPORT_SIZE]);
        assert_eq!(
            handler.handle_packet(&partial),
            Some(PacketOutcome::NeedMore)
        );

        let other = command_packet(other_cid, CtapHidCommand::Ping, b"");
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&other) else {
            panic!("expected channel-busy response");
        };
        assert_error(response, other_cid, CtapHidError::Busy);

        let resynchronize = command_packet(active_cid, CtapHidCommand::Init, b"12345678");
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&resynchronize) else {
            panic!("expected resynchronization response");
        };
        assert_eq!(response.command, CtapHidCommand::Init);
        assert_eq!(&response.payload[8..12], &active_cid.to_be_bytes());
        assert!(handler.pending.is_none());
    }

    #[test]
    fn incomplete_transactions_time_out() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let partial = command_packet(cid, CtapHidCommand::Ping, &[0xaa; REPORT_SIZE]);
        assert_eq!(
            handler.handle_packet(&partial),
            Some(PacketOutcome::NeedMore)
        );
        handler
            .pending
            .as_mut()
            .expect("pending request")
            .started_at = Instant::now() - ASSEMBLY_TIMEOUT;

        let Some(PacketOutcome::Response(response)) = handler.poll().unwrap() else {
            panic!("expected timeout response");
        };
        assert_error(response, cid, CtapHidError::Timeout);
        assert!(handler.pending.is_none());
    }

    #[test]
    fn timeout_releases_channel_while_old_worker_is_still_running() {
        struct DelayedSelection(mpsc::Sender<()>, mpsc::Receiver<()>);
        impl crate::approval::UserApproval for DelayedSelection {
            fn approve(&self, _: &str) -> bool {
                self.0.send(()).unwrap();
                self.1.recv_timeout(Duration::from_secs(5)).unwrap();
                true
            }
        }
        let (entered, waiting) = mpsc::channel();
        let (release, gate) = mpsc::channel();
        let dir = std::env::temp_dir().join(format!("ctaphid-timeout-{}", std::process::id()));
        let mut handler = PacketHandler::new_with_user_approval(
            dir.clone(),
            None,
            Box::new(DelayedSelection(entered, gate)),
        );
        let a = allocate_channel(&mut handler);
        let b = allocate_channel(&mut handler);
        let first = Instant::now();
        let selection = command_packet(
            a,
            CtapHidCommand::Cbor,
            &[ctap2::Ctap2Command::Selection.into()],
        );
        assert_eq!(
            handler.handle_packet_at(&selection, first),
            Some(PacketOutcome::Processing)
        );
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        let at = first + TRANSACTION_TIMEOUT;
        let ping = command_packet(b, CtapHidCommand::Ping, b"ready");
        assert_eq!(
            handler.receive_at(&ping, at).collect::<Vec<_>>(),
            [
                PacketOutcome::Response(error(a, CtapHidError::Timeout)),
                PacketOutcome::Response(Response {
                    cid: b,
                    command: CtapHidCommand::Ping,
                    payload: b"ready".to_vec()
                }),
            ]
        );
        let info = command_packet(
            b,
            CtapHidCommand::Cbor,
            &[ctap2::Ctap2Command::GetInfo.into()],
        );
        assert_eq!(
            handler.receive_at(&info, at).collect::<Vec<_>>(),
            [PacketOutcome::Processing]
        );
        release.send(()).unwrap();
        let response = wait_cbor(&mut handler);
        assert_eq!(response.cid, b);
        assert_eq!(response.payload[0], 0);
        assert!(response.payload.len() > 1); // GetInfo, not the late Selection.
        assert!(handler.poll().unwrap().is_none());
        drop(handler);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn worker_skips_expired_cbor_before_transport_poll() {
        struct NoPrompt;
        impl crate::approval::UserApproval for NoPrompt {
            fn approve(&self, _: &str) -> bool {
                panic!("expired queued Selection requested approval");
            }
            fn approve_context_controlled(
                &self,
                _: &tpm_passkey_protocol::ApprovalContext,
                _: &crate::approval::ApprovalControl,
            ) -> crate::approval::ApprovalOutcome {
                panic!("expired queued Selection entered the approval provider");
            }
        }
        let (release, gate) = mpsc::channel();
        let dir = std::env::temp_dir().join(format!("ctaphid-queued-{}", std::process::id()));
        let store = dir.clone();
        let mut handler = PacketHandler::spawn(move |_| {
            gate.recv_timeout(Duration::from_secs(5)).unwrap();
            Some(ctap2::Authenticator::new_with_approval(
                store,
                None,
                Box::new(NoPrompt),
            ))
        });
        let cid = allocate_channel(&mut handler);
        let selection = command_packet(
            cid,
            CtapHidCommand::Cbor,
            &[ctap2::Ctap2Command::Selection.into()],
        );
        let start = Instant::now() - TRANSACTION_TIMEOUT;
        assert_eq!(
            handler.handle_packet_at(&selection, start),
            Some(PacketOutcome::Processing)
        );
        release.send(()).unwrap();
        let result = handler
            .worker_rx
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        assert_eq!(result.payload, [0x2d]);
        // Even when a completion is ready before the next poll, timeout wins.
        let (tx, rx) = mpsc::channel();
        handler.worker_rx = rx;
        tx.send(result).unwrap();
        assert_eq!(
            handler.poll().unwrap(),
            Some(PacketOutcome::Response(error(cid, CtapHidError::Timeout)))
        );
        assert!(handler.poll().unwrap().is_none());
        drop(handler);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn wait_cbor(handler: &mut PacketHandler) -> Response {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(PacketOutcome::Response(response)) = handler.poll().unwrap()
                && response.command == CtapHidCommand::Cbor
            {
                return response;
            }
            assert!(
                Instant::now() < deadline,
                "worker did not become responsive"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn fragments_share_total_budget_and_stalled_worker_queue_is_bounded() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let (tx, commands) = mpsc::channel();
        handler.worker_tx = tx; // Never consume worker commands until the end.
        let first = Instant::now();
        let packets = encode_message(cid, CtapHidCommand::Cbor, &[0; REPORT_SIZE]);
        assert_eq!(
            handler.receive_at(&packets[0], first).collect::<Vec<_>>(),
            [PacketOutcome::NeedMore]
        );
        assert_eq!(
            handler
                .receive_at(&packets[1], first + ASSEMBLY_TIMEOUT / 2)
                .collect::<Vec<_>>(),
            [PacketOutcome::Processing]
        );
        let next = command_packet(cid, CtapHidCommand::Cbor, &[4]);
        let timeout = PacketOutcome::Response(error(cid, CtapHidError::Timeout));
        assert_eq!(
            handler
                .receive_at(&next, first + TRANSACTION_TIMEOUT)
                .collect::<Vec<_>>(),
            [timeout.clone(), PacketOutcome::Processing]
        );
        assert_eq!(
            handler
                .receive_at(&next, first + 2 * TRANSACTION_TIMEOUT)
                .collect::<Vec<_>>(),
            [
                timeout,
                PacketOutcome::Response(error(cid, CtapHidError::Busy))
            ]
        );
        let init = command_packet(cid, CtapHidCommand::Init, b"12345678");
        for _ in 0..10 {
            assert!(matches!(
                handler
                    .receive_at(&init, first + 2 * TRANSACTION_TIMEOUT)
                    .next(),
                Some(PacketOutcome::Response(Response {
                    command: CtapHidCommand::Init,
                    ..
                }))
            ));
        }
        assert_eq!(commands.try_iter().count(), 4); // Two requests, each followed by one state clear.
    }

    struct PendingApproval;

    impl crate::approval::UserApproval for PendingApproval {
        fn approve(&self, _: &str) -> bool {
            panic!("CTAP must use the controlled approval API")
        }

        fn approve_controlled(
            &self,
            _: &str,
            control: &crate::approval::ApprovalControl,
        ) -> crate::approval::ApprovalOutcome {
            // Never approves itself: only transaction cancellation/deadline can
            // release the worker. A fixed sleep would not verify cancellation.
            loop {
                if let Some(outcome) = control.stopped() {
                    return outcome;
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }

    #[test]
    fn cbor_processing_emits_keepalive_and_cancel_has_no_direct_response() {
        let store_dir =
            std::env::temp_dir().join(format!("tpm-passkey-ctaphid-cancel-{}", std::process::id()));
        let mut handler = PacketHandler::new_with_user_approval(
            store_dir.clone(),
            None,
            Box::new(PendingApproval),
        );
        let cid = allocate_channel(&mut handler);
        let selection = command_packet(
            cid,
            CtapHidCommand::Cbor,
            &[ctap2::Ctap2Command::Selection.into()],
        );
        assert_eq!(
            handler.handle_packet(&selection),
            Some(PacketOutcome::Processing)
        );

        thread::sleep(KEEPALIVE_INTERVAL + Duration::from_millis(20));
        let Some(PacketOutcome::Response(keepalive)) = handler.poll().unwrap() else {
            panic!("expected keepalive");
        };
        assert_eq!(keepalive.command, CtapHidCommand::Keepalive);
        assert_eq!(keepalive.payload, vec![2]);

        let cancel = command_packet(cid, CtapHidCommand::Cancel, b"");
        assert_eq!(handler.handle_packet(&cancel), Some(PacketOutcome::Ignored));

        let cancelled = wait_cbor(&mut handler);
        assert_eq!(cancelled.payload, vec![0x2d]);
        // CANCEL must actually free the worker for a subsequent transaction.
        let info = command_packet(
            cid,
            CtapHidCommand::Cbor,
            &[ctap2::Ctap2Command::GetInfo.into()],
        );
        assert_eq!(
            handler.handle_packet(&info),
            Some(PacketOutcome::Processing)
        );
        assert_eq!(wait_cbor(&mut handler).payload[0], 0);
        let _ = std::fs::remove_dir_all(store_dir);
    }

    #[test]
    fn wink_is_not_advertised_or_acknowledged_without_identification() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let packet = command_packet(cid, CtapHidCommand::Wink, &[]);
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
            panic!("expected unsupported command error");
        };
        assert_error(response, cid, CtapHidError::Command);
    }

    #[test]
    fn keepalive_reports_status_changes_without_waiting_for_the_interval() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let status = Arc::new(AtomicU8::new(KEEPALIVE_PROCESSING));
        handler.processing = Some(ProcessingRequest {
            deadline: Instant::now() + TRANSACTION_TIMEOUT,
            id: 1,
            cid,
            cancelled: Arc::new(AtomicBool::new(false)),
            status: status.clone(),
            last_keepalive: Instant::now(),
            last_keepalive_status: KEEPALIVE_PROCESSING,
        });
        assert!(handler.poll().unwrap().is_none());
        status.store(2, Ordering::SeqCst);
        let Some(PacketOutcome::Response(response)) = handler.poll().unwrap() else {
            panic!("expected status-change keepalive");
        };
        assert_eq!(response.command, CtapHidCommand::Keepalive);
        assert_eq!(response.payload, vec![2]);
        assert!(handler.poll().unwrap().is_none());
        status.store(KEEPALIVE_PROCESSING, Ordering::SeqCst);
        let Some(PacketOutcome::Response(response)) = handler.poll().unwrap() else {
            panic!("expected return-to-processing keepalive");
        };
        assert_eq!(response.payload, vec![KEEPALIVE_PROCESSING]);
    }

    #[test]
    fn empty_cbor_is_a_transport_length_error() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let packet = command_packet(cid, CtapHidCommand::Cbor, &[]);
        let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
            panic!("expected transport error");
        };
        assert_error(response, cid, CtapHidError::Length);
        assert!(handler.processing.is_none());
    }

    #[test]
    fn spurious_continuations_are_ignored_on_every_channel() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        for spurious_cid in [0, 42, BROADCAST_CID, cid] {
            let mut packet = [0; REPORT_SIZE];
            packet[..4].copy_from_slice(&spurious_cid.to_be_bytes());
            assert_eq!(handler.handle_packet(&packet), Some(PacketOutcome::Ignored));
        }
    }

    #[test]
    fn inactive_cancel_is_ignored_even_with_invalid_length() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let packet = command_packet(cid, CtapHidCommand::Cancel, b"invalid");
        assert_eq!(handler.handle_packet(&packet), Some(PacketOutcome::Ignored));
    }

    #[test]
    fn malformed_active_cancel_has_no_reply_and_does_not_cancel() {
        let mut handler = PacketHandler::default();
        let cid = allocate_channel(&mut handler);
        let cancelled = Arc::new(AtomicBool::new(false));
        handler.processing = Some(ProcessingRequest {
            deadline: Instant::now() + TRANSACTION_TIMEOUT,
            id: 1,
            cid,
            cancelled: cancelled.clone(),
            status: Arc::new(AtomicU8::new(KEEPALIVE_PROCESSING)),
            last_keepalive: Instant::now(),
            last_keepalive_status: KEEPALIVE_PROCESSING,
        });
        let packet = command_packet(cid, CtapHidCommand::Cancel, b"invalid");
        assert_eq!(handler.handle_packet(&packet), Some(PacketOutcome::Ignored));
        assert!(!cancelled.load(Ordering::SeqCst));
    }

    #[test]
    fn cm_cursors_follow_the_cbor_channel() {
        fn cbor(handler: &mut PacketHandler, cid: u32, payload: &[u8]) -> Vec<u8> {
            for packet in encode_message(cid, CtapHidCommand::Cbor, payload) {
                assert!(matches!(
                    handler.handle_packet(&packet),
                    Some(PacketOutcome::NeedMore | PacketOutcome::Processing)
                ));
            }
            wait_cbor(handler).payload
        }
        for rps in [true, false] {
            let (tx, rx) = mpsc::channel();
            let mut handler = PacketHandler::spawn(move |_| {
                let (auth, begin, next) = ctap2::tests::cm_cursor_fixture(rps);
                tx.send((begin, next)).unwrap();
                Some(auth)
            });
            let (begin, next) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let first = allocate_channel(&mut handler);
            assert_eq!(cbor(&mut handler, first, &begin)[0], 0);
            let other = allocate_channel(&mut handler);
            let init = command_packet(other, CtapHidCommand::Init, b"12345678");
            let cancel = command_packet(other, CtapHidCommand::Cancel, b"");
            handler.handle_packet(&init);
            assert_eq!(handler.handle_packet(&cancel), Some(PacketOutcome::Ignored));
            assert_eq!(cbor(&mut handler, first, &next)[0], 0);

            assert_eq!(cbor(&mut handler, first, &begin)[0], 0);
            assert_eq!(cbor(&mut handler, other, &next), [0x30]); // NOT_ALLOWED
            assert_eq!(cbor(&mut handler, other, &begin)[0], 0); // token still valid
            assert_eq!(cbor(&mut handler, other, &next)[0], 0);
            assert_eq!(cbor(&mut handler, other, &begin)[0], 0);
            handler.handle_packet(&init);
            assert_eq!(cbor(&mut handler, other, &next), [0x30]);
        }
    }

    #[test]
    fn malformed_init_does_not_allocate_a_channel_or_abort_a_request() {
        let mut handler = PacketHandler::default();
        for len in [5, MAX_PAYLOAD_SIZE + 1] {
            let packet = command_packet(BROADCAST_CID, CtapHidCommand::Init, &vec![0; len]);
            handler.handle_packet(&packet);
            assert!(handler.allocated_channels.is_empty());
        }
        let cid = allocate_channel(&mut handler);
        let partial = command_packet(cid, CtapHidCommand::Ping, &[0; REPORT_SIZE]);
        assert_eq!(
            handler.handle_packet(&partial),
            Some(PacketOutcome::NeedMore)
        );
        for len in [5, MAX_PAYLOAD_SIZE + 1] {
            let packet = command_packet(cid, CtapHidCommand::Init, &vec![0; len]);
            let Some(PacketOutcome::Response(response)) = handler.handle_packet(&packet) else {
                panic!("expected length error");
            };
            assert_error(response, cid, CtapHidError::Length);
            assert!(handler.pending.is_some());
        }
    }

    #[test]
    fn response_fragmentation_preserves_payload_and_sequence_numbers() {
        let payload = vec![0x5a; 200];
        let packets = encode_message(9, CtapHidCommand::Ping, &payload);
        assert_eq!(packets.len(), 4);
        assert_eq!(packets[0][4], TYPE_INIT | CtapHidCommand::Ping.byte());
        assert_eq!(&packets[0][5..7], &(payload.len() as u16).to_be_bytes());
        assert_eq!(packets[1][4], 0);
        assert_eq!(packets[2][4], 1);
        assert_eq!(packets[3][4], 2);

        let mut reconstructed = packets[0][7..].to_vec();
        for packet in &packets[1..] {
            reconstructed.extend_from_slice(&packet[5..]);
        }
        reconstructed.truncate(payload.len());
        assert_eq!(reconstructed, payload);
    }
}
