use crate::{
    engine::{DEADLINE, Flow, Shared, UDP_IDLE},
    vless,
    wire::{Target, invalid},
};
use std::{collections::HashMap, io, sync::Arc};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinSet, time::timeout};

pub(crate) type Packet = (Target, Vec<u8>);

/// Both halves share one deadline; checking it never cancels a partial TCP frame.
pub(crate) struct AssociationIdle(std::sync::Mutex<tokio::time::Instant>);

impl AssociationIdle {
    pub fn new() -> Self {
        Self(std::sync::Mutex::new(tokio::time::Instant::now()))
    }

    pub fn record_packet(&self) {
        *self.0.lock().unwrap() = tokio::time::Instant::now();
    }

    pub async fn expired(&self) {
        loop {
            let deadline = *self.0.lock().unwrap() + UDP_IDLE;
            if deadline <= tokio::time::Instant::now() {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// One bounded worker per destination. Every new mapping is routed independently.
pub(crate) async fn dispatch(
    shared: &Arc<Shared>,
    inbound: &str,
    peer: Option<crate::process::Peer>,
    mut packets: mpsc::Receiver<Packet>,
    responses: mpsc::Sender<Packet>,
) {
    let mut flows: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut workers = JoinSet::new();
    loop {
        tokio::select! {
            _=workers.join_next(),if !workers.is_empty()=>{flows.retain(|_,s|!s.is_closed());}
            packet=packets.recv()=>{
                let Some((dst,data))=packet else {break};
                if let Some(active)=flows.get(&dst).filter(|s|!s.is_closed()){let _=active.try_send(data);continue;}
                flows.retain(|_,s|!s.is_closed());
                if flows.len()>=32 {continue;}
                let (send,recv)=mpsc::channel(4);let _=send.try_send(data);flows.insert(dst.clone(),send);
                let responses=responses.clone();let owner=shared.clone();let tag=inbound.to_owned();
                workers.spawn(async move{
                    let mut packets=crate::sniff::UdpPackets::new(recv);
                    let Ok(flow)=owner.flow_with(&tag,&dst,"udp",None,peer,&mut packets).await else{return};
                    tokio::select!{_=flow.cancel.cancelled()=>{},_=forward(&flow,&dst,packets,responses,None)=>{}}
                });
            }
        }
    }
}

pub(crate) async fn forward(
    flow: &Flow,
    dst: &Target,
    mut recv: crate::sniff::UdpPackets,
    send: mpsc::Sender<Packet>,
    ptb: Option<mpsc::Sender<(Vec<u8>, usize)>>,
) -> io::Result<()> {
    let reply = |packet| {
        if ptb.is_some() {
            flow.shared.udp_queue_drops.reply(&send, packet);
        } else {
            let _ = send.try_send(packet);
        }
    };
    let Some(out) = flow.out() else {
        while let Some(q) = timeout(UDP_IDLE, recv.recv()).await? {
            if let Ok(response) = flow.context.dns_reply(&q, true).await {
                reply((dst.clone(), response));
            }
        }
        return Ok(());
    };
    let concrete;
    let dst = if let Some(ip) = flow.addresses.first() {
        concrete = Target::new(&ip.to_string(), flow.target.port)?;
        &concrete
    } else {
        &flow.target
    };
    match out.kind.as_str() {
        "direct" => {
            let socket = timeout(DEADLINE, async {
                let addresses = if flow.addresses.is_empty() {
                    flow.context.direct_ips(Some(out), &dst.host).await?
                } else {
                    flow.addresses.clone()
                };
                let mut last = invalid("no reachable UDP destination address");
                for ip in addresses {
                    let peer = std::net::SocketAddr::new(ip, dst.port);
                    let socket = match flow.snapshot.egress.udp(peer).and_then(UdpSocket::from_std)
                    {
                        Ok(s) => s,
                        Err(e) => {
                            last = e;
                            continue;
                        }
                    };
                    match socket.connect(peer).await {
                        Ok(()) => return Ok(socket),
                        Err(e) => last = e,
                    }
                }
                Err(last)
            })
            .await??;
            let source = socket.peer_addr()?;
            let v6 = source.is_ipv6();
            let mut fragmentation = None;
            let source = Target::new(&source.ip().to_string(), source.port())?;
            let mut buf = vec![0; 65535];
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv_record()=>{
                        let Some((d,quote))=dat else{break};
                        if let Some(ref q)=quote && fragmentation!=Some(q.can_fragment){
                            crate::tun::direct_mtu::fragmentation(&socket,v6,q.can_fragment)?;
                            fragmentation=Some(q.can_fragment);
                        }
                        if let Err(error)=socket.send(&d).await {
                            if let Some(report)=ptb.as_ref() && crate::tun::direct_mtu::too_large(&error) {
                                if let Some(q)=quote && let Some(mtu)=crate::tun::direct_mtu::inner_limit(&socket,v6,&q,d.len()){
                                    let _=report.try_send((q.bytes,mtu));
                                }
                                continue;
                            }
                            return Err(error);
                        }
                        flow.sent(d.len());
                    }
                    n=socket.recv(&mut buf)=>{
                        // A delayed error is not proof about a particular request.
                        if ptb.is_some() && n.as_ref().is_err_and(crate::tun::direct_mtu::too_large){continue;}
                        let n=n?;flow.received(n);
                        reply((source.clone(),buf[..n].to_vec()));
                    }
                }
            }
        }
        "hysteria2" => {
            let mut session = timeout(DEADLINE, flow.snapshot.hy_udp(&flow.context, out)).await??;
            loop {
                tokio::select! {
                    _=tokio::time::sleep(UDP_IDLE)=>break,
                    dat=recv.recv()=>{let Some(d)=dat else{break};session.send(&dst.authority(),&d)?;flow.sent(d.len());}
                    packet=session.recv()=>{
                        let (src,d)=packet?;flow.received(d.len());
                        reply((Target::parse(&src)?,d));
                    }
                }
            }
        }
        "vless" => {
            let stream = timeout(
                DEADLINE,
                out.dial_vless(&flow.context, dst, vless::Command::Udp),
            )
            .await??;
            let xudp = out.tls.reality.is_some();
            let (mut r, mut w) = tokio::io::split(stream);
            let idle = AssociationIdle::new();
            let upload = async {
                let mut first = true;
                while let Some(d) = recv.recv().await {
                    idle.record_packet();
                    if xudp {
                        vless::reality::write_xudp(&mut w, &dst.host, dst.port, &d, first).await?;
                        first = false;
                    } else {
                        vless::write_packet(&mut w, &d).await?;
                    }
                    flow.sent(d.len());
                }
                Ok(())
            };
            let download = async {
                loop {
                    let (source, bytes) = if xudp {
                        vless::reality::read_xudp_from(&mut r).await?
                    } else {
                        (None, vless::read_packet(&mut r).await?)
                    };
                    idle.record_packet();
                    let source = match source {
                        Some((host, port)) => Target::new(&host, port)?,
                        None => dst.clone(),
                    };
                    flow.received(bytes.len());
                    reply((source, bytes));
                }
            };
            tokio::select! {r=upload=>return r,r=download=>return r,_=idle.expired()=>return Ok(())}
        }
        _ => return Err(invalid("unsupported UDP outbound")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn activity_postpones_the_existing_timer_then_real_inactivity_expires() {
        let idle = AssociationIdle::new();
        let expiry = idle.expired();
        tokio::pin!(expiry);
        let half = UDP_IDLE / 2;
        for _ in 0..3 {
            assert!(timeout(half, &mut expiry).await.is_err());
            idle.record_packet();
        }
        let start = tokio::time::Instant::now();
        timeout(UDP_IDLE + Duration::from_secs(1), expiry)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), UDP_IDLE);
    }
}
