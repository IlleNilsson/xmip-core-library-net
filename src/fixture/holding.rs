//! Peers that hold a listener up rather than ask it anything, for the
//! tests of every listener of Xmip's own parts held to its counts
//! (`accepting::Counts`) and its handshake bounded in all (`tls::bounded`):
//! one that connects and says nothing ([`silent`]), one that sends a TLS
//! `ClientHello` a byte at a time ([`Dribbling`]), and whether the listener
//! closed a connection ([`closed`]). Written once for the operate plane's,
//! Xmip Storage's and the sync plane's tests (2026-12-02).

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::thread::JoinHandle;
use std::time::Duration;

/// How often a dribbling peer sends its next byte: each read a listener
/// makes gets one long before its own wait could end.
const DRIBBLE: Duration = Duration::from_millis(20);

/// A connection to `at` that says nothing, waiting `patience` at most on
/// each read.
///
/// # Panics
///
/// Where it does not connect within `patience`: a test's peer, failing it.
#[must_use]
pub fn silent(at: SocketAddr, patience: Duration) -> TcpStream {
    let tcp = crate::connect(at, Some(patience)).expect("connected");
    tcp.set_read_timeout(Some(patience)).expect("bounded");
    tcp
}

/// Whether the listener closed `tcp`: a read that ends, rather than one
/// that waits its timeout out.
#[must_use]
pub fn closed(tcp: &mut TcpStream) -> bool {
    let mut byte = [0u8; 1];
    match tcp.read(&mut byte) {
        Ok(0) => true,
        Ok(_) => false,
        Err(error) => !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
    }
}

/// A connection sending a TLS record of a `ClientHello` 512 bytes long, a
/// byte each 20 ms, and the thread sending it.
pub struct Dribbling {
    /// The connection, read by the test to see the listener close it.
    pub tcp: TcpStream,
    sending: Option<JoinHandle<()>>,
}

impl Dribbling {
    /// A connection to `at` dribbling its hello, waiting `patience` at most
    /// on each read.
    ///
    /// # Panics
    ///
    /// Where it does not connect within `patience`, or its socket cannot be
    /// shared with its sending thread.
    #[must_use]
    pub fn to(at: SocketAddr, patience: Duration) -> Self {
        let tcp = silent(at, patience);
        let mut writing = tcp.try_clone().expect("a writer");
        let sending = std::thread::spawn(move || {
            let record = [0x16_u8, 0x03, 0x01, 0x02, 0x00, 0x01];
            for byte in record.into_iter().chain(std::iter::repeat(0)).take(517) {
                if writing.write_all(&[byte]).is_err() {
                    return;
                }
                std::thread::sleep(DRIBBLE);
            }
        });
        Self {
            tcp,
            sending: Some(sending),
        }
    }
}

impl Drop for Dribbling {
    /// Hung up, so its thread ends at its next byte, and joined.
    fn drop(&mut self) {
        let _ = self.tcp.shutdown(Shutdown::Both);
        if let Some(sending) = self.sending.take() {
            let _ = sending.join();
        }
    }
}
