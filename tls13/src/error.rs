//! Error and alert types.

use std::fmt;
use std::io;

/// TLS alert descriptions (RFC 8446 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AlertDescription {
    CloseNotify = 0,
    UnexpectedMessage = 10,
    BadRecordMac = 20,
    RecordOverflow = 22,
    HandshakeFailure = 40,
    BadCertificate = 42,
    UnsupportedCertificate = 43,
    CertificateRevoked = 44,
    CertificateExpired = 45,
    CertificateUnknown = 46,
    IllegalParameter = 47,
    UnknownCa = 48,
    AccessDenied = 49,
    DecodeError = 50,
    DecryptError = 51,
    ProtocolVersion = 70,
    InsufficientSecurity = 71,
    InternalError = 80,
    InappropriateFallback = 86,
    UserCanceled = 90,
    MissingExtension = 109,
    UnsupportedExtension = 110,
    UnrecognizedName = 112,
    BadCertificateStatusResponse = 113,
    UnknownPskIdentity = 115,
    CertificateRequired = 116,
    NoApplicationProtocol = 120,
    /// An alert code this implementation does not know.
    Unknown = 255,
}

impl AlertDescription {
    pub(crate) fn from_u8(v: u8) -> Self {
        use AlertDescription::*;
        match v {
            0 => CloseNotify,
            10 => UnexpectedMessage,
            20 => BadRecordMac,
            22 => RecordOverflow,
            40 => HandshakeFailure,
            42 => BadCertificate,
            43 => UnsupportedCertificate,
            44 => CertificateRevoked,
            45 => CertificateExpired,
            46 => CertificateUnknown,
            47 => IllegalParameter,
            48 => UnknownCa,
            49 => AccessDenied,
            50 => DecodeError,
            51 => DecryptError,
            70 => ProtocolVersion,
            71 => InsufficientSecurity,
            80 => InternalError,
            86 => InappropriateFallback,
            90 => UserCanceled,
            109 => MissingExtension,
            110 => UnsupportedExtension,
            112 => UnrecognizedName,
            113 => BadCertificateStatusResponse,
            115 => UnknownPskIdentity,
            116 => CertificateRequired,
            120 => NoApplicationProtocol,
            _ => Unknown,
        }
    }
}

/// Everything that can go wrong while configuring or running a connection.
#[derive(Debug)]
pub enum Error {
    /// The underlying transport failed.
    Io(io::Error),
    /// The peer violated the protocol (or negotiation failed). The given
    /// fatal alert was sent to the peer before the connection was torn down.
    Protocol {
        alert: AlertDescription,
        reason: String,
    },
    /// The peer sent a fatal alert.
    PeerAlert(AlertDescription),
    /// The peer closed the transport without sending `close_notify`.
    UnexpectedEof,
    /// Invalid configuration, certificate or key material.
    Config(String),
}

impl Error {
    pub(crate) fn proto(alert: AlertDescription, reason: impl Into<String>) -> Self {
        Error::Protocol {
            alert,
            reason: reason.into(),
        }
    }
    pub(crate) fn decode(reason: impl Into<String>) -> Self {
        Self::proto(AlertDescription::DecodeError, reason)
    }
    pub(crate) fn illegal(reason: impl Into<String>) -> Self {
        Self::proto(AlertDescription::IllegalParameter, reason)
    }
    pub(crate) fn unexpected(reason: impl Into<String>) -> Self {
        Self::proto(AlertDescription::UnexpectedMessage, reason)
    }
    pub(crate) fn internal(reason: impl Into<String>) -> Self {
        Self::proto(AlertDescription::InternalError, reason)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "I/O error: {e}"),
            Error::Protocol { alert, reason } => write!(f, "TLS error ({alert:?}): {reason}"),
            Error::PeerAlert(a) => write!(f, "peer sent fatal alert: {a:?}"),
            Error::UnexpectedEof => write!(f, "connection closed without close_notify"),
            Error::Config(s) => write!(f, "configuration error: {s}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Error::UnexpectedEof
        } else {
            Error::Io(e)
        }
    }
}

impl From<Error> for io::Error {
    fn from(e: Error) -> Self {
        match e {
            Error::Io(e) => e,
            Error::UnexpectedEof => io::Error::new(io::ErrorKind::UnexpectedEof, e),
            other => io::Error::new(io::ErrorKind::InvalidData, other),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
