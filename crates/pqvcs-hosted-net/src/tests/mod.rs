use super::*;

mod keep_alive;
mod protocol;

fn scope() -> HostedScope {
    HostedScope::new([1; 16], [2; 16], [3; 16], [4; 16], "target").unwrap()
}
fn request() -> HostedRequest {
    HostedRequest {
        scope: scope(),
        operation: "status".into(),
        request_id: b"r1".to_vec(),
        expected_revision: 0,
        payload: b"hello".to_vec(),
    }
}
fn credential() -> PeerCredential {
    PeerCredential::client("client", b"test-peer-secret-32-bytes-long!!!!".to_vec())
}
fn raw_start(addr: SocketAddr, request: &HostedRequest) -> (TcpStream, [u8; 16], [u8; 16]) {
    let descriptor = descriptor(request).unwrap();
    let mut stream = TcpStream::connect(addr).unwrap();
    let deadline = Deadline::after(Duration::from_secs(2));
    let cancel = CancellationToken::new();
    write_frame(
        &mut stream,
        &encode_hello("client", request, descriptor).unwrap(),
        deadline,
        &cancel,
    )
    .unwrap();
    let challenge = decode_challenge(&read_frame(&mut stream, deadline, &cancel).unwrap()).unwrap();
    (stream, challenge.1, challenge.2)
}
fn raw_auth(
    stream: &mut TcpStream,
    request: &HostedRequest,
    token: [u8; 16],
    session: [u8; 16],
    nonce: [u8; 16],
) -> Result<HostedResponse, TransportError> {
    let deadline = Deadline::after(Duration::from_secs(2));
    let cancel = CancellationToken::new();
    let signature = sign_bytes(
        b"test-peer-secret-32-bytes-long!!!!",
        &auth_material(request, token, nonce, session)?,
    );
    write_frame(
        stream,
        &encode_auth_frame(request, token, nonce, &signature)?,
        deadline,
        &cancel,
    )?;
    decode_auth_response_or_error(
        &read_frame(stream, deadline, &cancel)?,
        b"test-peer-secret-32-bytes-long!!!!",
        token,
        session,
        descriptor(request)?,
    )
}
