//! Defines ADS error types.

use std::{error::Error as StdError, fmt, io, result::Result as StdResult, sync::Arc};

use crate::InvokeId;

/// Result alias for `ads::Error`.
pub type Result<T> = StdResult<T, Error>;

/// An ADS failure with context about the operation that failed.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{context}: {kind}")]
pub struct Error {
    context: String,
    #[source]
    kind: ErrorKind,
}

impl Error {
    /// Inspect the failure independently of its operation context.
    pub fn kind(&self) -> &ErrorKind {
        &self.kind
    }

    pub(crate) fn new(context: impl ToString, kind: ErrorKind) -> Self {
        Self { kind, context: context.to_string() }
    }

    pub(crate) fn io(context: impl ToString, err: io::Error) -> Self {
        let source = IoError(Arc::new(err));
        Self::new(context, ErrorKind::Io(source))
    }

    pub(crate) fn ads(context: impl ToString, code: u32) -> Self {
        Self::new(context, ErrorKind::Ads(code))
    }

    pub(crate) fn reply(context: impl ToString, more: impl ToString, invoke_id: Option<InvokeId>) -> Self {
        Self::new(context, ErrorKind::Reply(more.to_string(), invoke_id))
    }

    pub(crate) fn internal(context: impl ToString, error: impl ToString) -> Self {
        Self::new(context, ErrorKind::Internal(error.to_string()))
    }

    pub(crate) fn other(context: impl ToString, detail: impl Into<String>) -> Self {
        Self::new(context, ErrorKind::Other(detail.into()))
    }
}

/// An I/O failure shared by all requests affected by the same connection error.
#[derive(Debug, Clone)]
pub struct IoError(Arc<io::Error>);

impl AsRef<io::Error> for IoError {
    fn as_ref(&self) -> &io::Error {
        &self.0
    }
}

impl fmt::Display for IoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl StdError for IoError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.as_ref())
    }
}

/// A collection of different errors that can happen with ADS requests.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ErrorKind {
    /// An IO error occurred.
    #[error("an I/O error occurred: {0}")]
    Io(#[source] IoError),

    /// The ADS server responded with an error code.
    #[error("ADS server returned an error: {msg} (error code: {0:#x})", msg = ads_error_str(*_0))]
    Ads(u32),

    /// An unexpected or malformed reply. Invoke ID is provided when available.
    #[error(
        "processed a malformed packet: {0}{suffix}",
        suffix = .1.map(|id| format!(" (invoke ID: {id})")).unwrap_or_default()
    )]
    Reply(String, Option<InvokeId>),

    /// An operation that should always succeed for the layout or types used by the client failed.
    #[error("internal error: {0}")]
    Internal(String),

    /// A failure outside the named categories. This includes request lengths
    /// that exceed the field width, a resolver that returns no addresses,
    /// and pending requests interrupted by channel closure or client shutdown.
    ///
    /// The string is diagnostic text and may change between releases.
    #[error("{0}")]
    Other(String),
}

fn ads_error_str(code: u32) -> &'static str {
    match ADS_ERRORS.binary_search_by_key(&code, |(code, _)| *code) {
        Ok(idx) => ADS_ERRORS[idx].1,
        Err(_) => "<unknown error code>",
    }
}

pub(crate) trait ExpectOk {
    type Output;

    fn expect_ok(self, context: impl ToString) -> Result<Self::Output>;
}

impl<T, E: fmt::Debug> ExpectOk for StdResult<T, E> {
    type Output = T;

    fn expect_ok(self, context: impl ToString) -> Result<T> {
        self.map_err(|e| {
            let err_str = format!("encountered an unexpected error: {e:?}");
            Error::internal(context, err_str)
        })
    }
}

pub(crate) trait ExpectSome {
    type Output;

    fn expect_some(self, context: impl ToString, err_str: impl ToString) -> Result<Self::Output>;
}

impl<T> ExpectSome for Option<T> {
    type Output = T;

    fn expect_some(self, context: impl ToString, err_str: impl ToString) -> Result<T> {
        self.ok_or_else(|| {
            let err_str = format!("encountered an unexpected empty value: '{}'", err_str.to_string());
            Error::internal(context, err_str)
        })
    }
}

/// The list of known ADS error codes from
/// [here](https://infosys.beckhoff.com/content/1033/tc3_ads_intro_howto/374277003.html?id=2736996179007627436).
pub const ADS_ERRORS: &[(u32, &str)] = &[
    (0x001, "Internal error"),
    (0x002, "No real-time"),
    (0x003, "Allocation locked - memory error"),
    (0x004, "Mailbox full - ADS message could not be sent"),
    (0x005, "Wrong receive HMSG"),
    (0x006, "Target port not found, possibly ADS server not started"),
    (0x007, "Target machine not found, possibly missing ADS routes"),
    (0x008, "Unknown command ID"),
    (0x009, "Invalid task ID"),
    (0x00A, "No IO"),
    (0x00B, "Unknown AMS command"),
    (0x00C, "Win32 error"),
    (0x00D, "Port not connected"),
    (0x00E, "Invalid AMS length"),
    (0x00F, "Invalid AMS NetID"),
    (0x010, "Low installation level"),
    (0x011, "No debugging available"),
    (0x012, "Port disabled - system service not started"),
    (0x013, "Port already connected"),
    (0x014, "AMS Sync Win32 error"),
    (0x015, "AMS Sync timeout"),
    (0x016, "AMS Sync error"),
    (0x017, "AMS Sync no index map"),
    (0x018, "Invalid AMS port"),
    (0x019, "No memory"),
    (0x01A, "TCP send error"),
    (0x01B, "Host unreachable"),
    (0x01C, "Invalid AMS fragment"),
    (0x01D, "TLS send error - secure ADS connection failed"),
    (0x01E, "Access denied - secure ADS access denied"),
    (0x500, "Router: no locked memory"),
    (0x501, "Router: memory size could not be changed"),
    (0x502, "Router: mailbox full"),
    (0x503, "Router: debug mailbox full"),
    (0x504, "Router: port type is unknown"),
    (0x505, "Router is not initialized"),
    (0x506, "Router: desired port number is already assigned"),
    (0x507, "Router: port not registered"),
    (0x508, "Router: maximum number of ports reached"),
    (0x509, "Router: port is invalid"),
    (0x50A, "Router is not active"),
    (0x50B, "Router: mailbox full for fragmented messages"),
    (0x50C, "Router: fragment timeout occurred"),
    (0x50D, "Router: port removed"),
    (0x700, "General device error"),
    (0x701, "Service is not supported by server"),
    (0x702, "Invalid index group"),
    (0x703, "Invalid index offset"),
    (0x704, "Reading/writing not permitted"),
    (0x705, "Parameter size not correct"),
    (0x706, "Invalid parameter value(s)"),
    (0x707, "Device is not in a ready state"),
    (0x708, "Device is busy"),
    (0x709, "Invalid OS context -> use multi-task data access"),
    (0x70A, "Out of memory"),
    (0x70B, "Invalid parameter value(s)"),
    (0x70C, "Not found (files, ...)"),
    (0x70D, "Syntax error in command or file"),
    (0x70E, "Objects do not match"),
    (0x70F, "Object already exists"),
    (0x710, "Symbol not found"),
    (0x711, "Symbol version invalid -> create a new handle"),
    (0x712, "Server is in an invalid state"),
    (0x713, "AdsTransMode not supported"),
    (0x714, "Notification handle is invalid"),
    (0x715, "Notification client not registered"),
    (0x716, "No more notification handles"),
    (0x717, "Notification size too large"),
    (0x718, "Device not initialized"),
    (0x719, "Device has a timeout"),
    (0x71A, "Query interface failed"),
    (0x71B, "Wrong interface required"),
    (0x71C, "Class ID is invalid"),
    (0x71D, "Object ID is invalid"),
    (0x71E, "Request is pending"),
    (0x71F, "Request is aborted"),
    (0x720, "Signal warning"),
    (0x721, "Invalid array index"),
    (0x722, "Symbol not active -> release handle and try again"),
    (0x723, "Access denied"),
    (0x724, "No license found -> activate license"),
    (0x725, "License expired"),
    (0x726, "License exceeded"),
    (0x727, "License invalid"),
    (0x728, "Invalid system ID in license"),
    (0x729, "License not time limited"),
    (0x72A, "License issue time in the future"),
    (0x72B, "License time period too long"),
    (0x72C, "Exception in device specific code -> check each device"),
    (0x72D, "License file read twice"),
    (0x72E, "Invalid signature"),
    (0x72F, "Invalid public key certificate"),
    (0x730, "Public key not known from OEM"),
    (0x731, "License not valid for this system ID"),
    (0x732, "Demo license prohibited"),
    (0x733, "Invalid function ID"),
    (0x734, "Outside the valid range"),
    (0x735, "Invalid alignment"),
    (0x736, "Invalid platform level"),
    (0x737, "Context - forward to passive level"),
    (0x738, "Content - forward to dispatch level"),
    (0x739, "Context - forward to real-time"),
    (0x740, "General client error"),
    (0x741, "Invalid parameter at service"),
    (0x742, "Polling list is empty"),
    (0x743, "Var connection already in use"),
    (0x744, "Invoke ID in use"),
    (0x745, "Timeout elapsed -> check route setting"),
    (0x746, "Error in Win32 subsystem"),
    (0x747, "Invalid client timeout value"),
    (0x748, "ADS port not opened"),
    (0x749, "No AMS address"),
    (0x750, "Internal error in ADS sync"),
    (0x751, "Hash table overflow"),
    (0x752, "Key not found in hash"),
    (0x753, "No more symbols in cache"),
    (0x754, "Invalid response received"),
    (0x755, "Sync port is locked"),
    (0x1000, "Internal error in real-time system"),
    (0x1001, "Timer value not valid"),
    (0x1002, "Task pointer has invalid value 0"),
    (0x1003, "Stack pointer has invalid value 0"),
    (0x1004, "Requested task priority already assigned"),
    (0x1005, "No free Task Control Block"),
    (0x1006, "No free semaphores"),
    (0x1007, "No free space in the queue"),
    (0x100D, "External sync interrupt already applied"),
    (0x100E, "No external sync interrupt applied"),
    (0x100F, "External sync interrupt application failed"),
    (0x1010, "Call of service function in wrong context"),
    (0x1017, "Intel VT-x not supported"),
    (0x1018, "Intel VT-x not enabled in BIOS"),
    (0x1019, "Missing function in Intel VT-x"),
    (0x101A, "Activation of Intel VT-x failed"),
];
