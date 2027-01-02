//! A private Waymesh HTTP CONNECT pair. Sail handles TLS, HTTP authentication
//! and UoT v2 on both ends. The special address stays inside CONNECT and
//! never goes to a DNS resolver or a second outbound.
use std::{io, pin::Pin};

use bytes::BytesMut;
use sail::{
    adapter::{OutboundDatagram, OutboundDatagramRecvHalf, OutboundDatagramSendHalf},
    embed::{
        Address, DatagramRecv, DatagramSend, Datagrams, HostOutbound, HostStream, SessionInfo, Via,
    },
    transport::uot,
};
use tokio::io::AsyncWriteExt;

type Task<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

pub(crate) struct Connect;

impl HostOutbound for Connect {
    fn stream<'a>(&'a self, session: &'a SessionInfo, via: &'a Via) -> Task<'a, HostStream> {
        Box::pin(via.stream("https", session))
    }

    fn datagrams<'a>(&'a self, session: &'a SessionInfo, via: &'a Via) -> Task<'a, Datagrams> {
        Box::pin(async move {
            let carrier = session.clone().with_destination(uot::magic_destination());
            let mut stream = via.stream("https", &carrier).await?;
            let mut request = BytesMut::new();
            uot::put_request(&mut request, false, &session.destination);
            stream.write_all(&request).await?;
            let (recv, send) =
                Box::new(uot::OutboundDatagram::new(stream, &session.destination)).split();
            Ok(Datagrams {
                recv: Box::new(Recv(recv)),
                send: Box::new(SendHalf(send)),
            })
        })
    }
}

struct Recv(Box<dyn OutboundDatagramRecvHalf>);

impl DatagramRecv for Recv {
    fn recv_from<'a>(&'a mut self, buf: &'a mut [u8]) -> Task<'a, (usize, Address)> {
        self.0.recv_from(buf)
    }
}

struct SendHalf(Box<dyn OutboundDatagramSendHalf>);

impl DatagramSend for SendHalf {
    fn send_to<'a>(&'a mut self, data: &'a [u8], address: &'a Address) -> Task<'a, ()> {
        Box::pin(async move { self.0.send_to(data, address).await.map(|_| ()) })
    }

    fn close(&mut self) -> Task<'_, ()> {
        self.0.close()
    }
}
