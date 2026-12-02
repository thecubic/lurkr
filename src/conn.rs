use crate::dispatcher::Dispatcher;
use rustls::server::{Accepted, Acceptor};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::Instant;

// === Lore section ===

// this is the core bright-idea for this project:
// simply peek the incoming connection and give
// it to rustls until rustls indicates it's ready
// for a full TLS connection, and then we pass
// that whole payload beneath us after using SNI
// as a routing mech

// what's dumb as fuck is I went for this while
// I worked on the "Proxygen" team at a place
// and didn't know how it worked yet and yeah it
// also ClientHello peeks lmao

// but Proxygen has other features, and my
// favorite is segfaults in prod because
// shared_ptr has a footgun ctor

// oncall-me, sarcastically: "Rust would have prevented this"
// old timer: "oh yeah? you wanna RIIR?"
// me: "I already started" *sends link to this github*

// largest size of TLS plaintext header+record
const PEEK_SIZE: usize = 16384 + 5;
// kill the connection if we don't get a CH in this time
const PEEK_DEADLINE: Duration = Duration::from_secs(10);
const PEEK_BACKOFF_MIN: Duration = Duration::from_millis(1);
const PEEK_BACKOFF_MAX: Duration = Duration::from_millis(100);

async fn peek_client_hello(socket: &TcpStream) -> Option<Accepted> {
    let mut peekbuf = vec![0u8; PEEK_SIZE];
    let deadline = Instant::now() + PEEK_DEADLINE;
    let mut backoff = PEEK_BACKOFF_MIN;
    let mut seen = 0;

    loop {
        let rsz = match tokio::time::timeout_at(deadline, socket.peek(&mut peekbuf)).await {
            Err(_) => {
                tracing::debug!("timed out waiting for a complete ClientHello ({seen} bytes seen)");
                return None;
            }
            Ok(Err(e)) => {
                tracing::debug!("couldn't peek from socket: {e}");
                return None;
            }
            Ok(Ok(rsz)) => rsz,
        };
        // EOF case
        if rsz == 0 {
            return None;
        }

        if rsz > seen {
            let data = &peekbuf[..rsz];

            // handle the confused-case where they plaintext HTTP'ed at us
            if data
                .windows(4)
                .any(|subslice| subslice == "HTTP".as_bytes())
            {
                tracing::debug!("HTTP connection detected, this only supports TLS");
                return None;
            }
            // hey I just SYNed you and this is crazy, but here's my number, so
            let mut tls_me_maybe = Acceptor::default();
            let mut rd = data;
            while !rd.is_empty() {
                match tls_me_maybe.read_tls(&mut rd) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) => {
                        tracing::debug!("couldn't read TLS data from connection: {e}");
                        return None;
                    }
                }
            }
            match tls_me_maybe.accept() {
                Ok(Some(accepted)) => return Some(accepted),
                Ok(None) => {
                    tracing::trace!("partial ClientHello ({rsz} bytes), peeking again");
                }
                Err((e, alert)) => {
                    tracing::debug!("err: {:?} alert: {:?}", e, alert);
                    return None;
                }
            }

            if rsz == peekbuf.len() {
                tracing::debug!("ClientHello exceeds {PEEK_SIZE}-byte peek buffer");
                return None;
            }

            seen = rsz;
            backoff = PEEK_BACKOFF_MIN;
        }

        if Instant::now() + backoff >= deadline {
            tracing::debug!("timed out waiting for a complete ClientHello ({seen} bytes seen)");
            return None;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(PEEK_BACKOFF_MAX);
    }
}

pub async fn handle_connection(socket: TcpStream) {
    let Some(accepted) = peek_client_hello(&socket).await else {
        return;
    };

    let ch = accepted.client_hello();
    match ch.server_name() {
        None => {
            // Didn't get SNI, send to first universal match
            tracing::debug!("no name indicated");
            if let Some(dispatcher) = Dispatcher::from_indicated("") {
                dispatcher.do_dispatch(socket).await
            } else {
                tracing::warn!("no dispatcher for zero-string: elvis left the building");
                panic!("zero-string dispatcher missing");
            }
        }
        Some(sn) => {
            tracing::debug!("indicated: {:?}", sn);
            if let Some(dispatcher) = Dispatcher::from_indicated(sn) {
                dispatcher.do_dispatch(socket).await
            } else {
                // should be unreachable
                panic!("no dispatcher for indicated");
            }
        }
    }
}
