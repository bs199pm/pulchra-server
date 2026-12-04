//! One UDP listener in the API process. Call generations isolate forwarding rooms.
use crate::{
    auth::{self, Error, invalid, unavailable},
    config::{Config, MediaConfig},
    conversations::{conflict, forbidden},
    media_calls::keys,
    storage,
};
use axum::{
    Extension, Json,
    extract::{Path, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
};
use pulchra_server::security::{human_id, parse_id};
use serde::Deserialize;
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use str0m::{
    Candidate, Event, IceConnectionState, Input, Output, Rtc,
    change::{SdpAnswer, SdpOffer},
    media::{KeyframeRequestKind, MediaData, Mid},
    net::{Protocol, Receive},
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot, watch},
};

#[derive(Clone)]
pub struct Service(Option<mpsc::Sender<Admission>>);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Offer {
    generation: u64,
    offer: SdpOffer,
    // The sender owns its publication. Each receiving m-line selects a roster device.
    tracks: Vec<Track>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Track {
    mid: String,
    source_device: String,
    kind: TrackKind,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq)]
#[serde(rename_all = "lowercase")]
enum TrackKind {
    Audio,
    Video,
}

struct Admission {
    call: [u8; 32],
    device: [u8; 32],
    input: Offer,
    music_source: Option<String>,
    deadline: watch::Receiver<Instant>,
    reply: oneshot::Sender<Result<SdpAnswer, Error>>,
}
struct Peer {
    call: [u8; 32],
    device: [u8; 32],
    generation: u64,
    tracks: Vec<Track>,
    rtc: Rtc,
    deadline: watch::Receiver<Instant>,
    handshake: Instant,
    last_keyframe_request: Option<Instant>,
    connected: bool,
    music_source: Option<String>,
    activity: Option<str0m::channel::ChannelId>,
    activity_window: Instant,
    activity_bytes: usize,
}
impl Service {
    pub async fn start(settings: Option<&MediaConfig>) -> Result<Self, &'static str> {
        let Some(settings) = settings else {
            return Ok(Self(None));
        };
        let socket = UdpSocket::bind(settings.bind)
            .await
            .map_err(|_| "could not bind media UDP socket")?;
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(run(socket, settings.advertised_address, rx));
        Ok(Self(Some(tx)))
    }
}

struct Authority {
    device: [u8; 32],
    members: Vec<String>,
    music_source: Option<String>,
}
async fn authority(
    config: &Config,
    headers: &HeaderMap,
    call: [u8; 32],
    generation: u64,
) -> Result<Authority, Error> {
    let mut conn = storage::connect_ready(config)
        .await
        .map_err(|_| unavailable())?;
    let tx = conn.client.transaction().await.map_err(|_| unavailable())?;
    let actor = auth::authenticate(&tx, config, headers).await?;
    let (_, current, roster, _) = keys::transport_fence(&tx, &call.to_vec(), &actor).await?;
    if generation != current as u64 {
        return Err(conflict());
    }
    let publication = tx.query_opt(
        "SELECT c.kind,s.source_device FROM media_key_publications p JOIN media_calls c ON c.id=p.call_id
         LEFT JOIN music_streams s ON s.call_id=c.id WHERE p.call_id=$1 AND p.generation=$2 AND c.kind IN ('call','music')",
        &[&call.as_slice(), &current],
    ).await.map_err(|_| unavailable())?.ok_or_else(conflict)?;
    let music_source=if publication.get::<_,String>(0)=="music" {
        let bytes=publication.get::<_,Option<Vec<u8>>>(1).ok_or_else(forbidden)?;
        Some(human_id("pdev_", &bytes.try_into().map_err(|_|unavailable())?))
    } else {None};
    let members = roster
        .into_iter()
        .map(|(_, d)| {
            d.try_into()
                .map(|id| human_id("pdev_", &id))
                .map_err(|_| unavailable())
        })
        .collect::<Result<Vec<_>, _>>()?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(Authority {
        device: actor.device,
        members,
        music_source,
    })
}
const WINDOW: Duration = Duration::from_millis(1200);
pub async fn offer(
    State(config): State<Arc<Config>>,
    Extension(service): Extension<Service>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Result<Json<Offer>, JsonRejection>,
) -> Result<Json<SdpAnswer>, Error> {
    let tx = service
        .0
        .ok_or(Error(StatusCode::SERVICE_UNAVAILABLE, "media_disabled"))?;
    let call = parse_id("call_", &id).map_err(|_| invalid())?;
    let Json(input) = body.map_err(|_| invalid())?;
    if input.tracks.is_empty() || input.tracks.len() > 32 {
        return Err(invalid());
    }
    let mut mids = std::collections::HashSet::new();
    let mut sources = std::collections::HashSet::new();
    let generation = input.generation;
    let allowed = authority(&config, &headers, call, generation).await?;
    let checked = Instant::now();
    for t in &input.tracks {
        if t.mid.is_empty()
            || t.mid.len() > 16
            || !t.mid.bytes().all(|b| b.is_ascii_alphanumeric())
            || !mids.insert(t.mid.as_str())
            || !sources.insert((&t.source_device, t.kind))
        {
            return Err(invalid());
        }
        if !allowed.members.contains(&t.source_device) {
            return Err(forbidden());
        }
        if let Some(source)=&allowed.music_source {
            if t.kind!=TrackKind::Audio || &t.source_device!=source {return Err(forbidden());}
        }
    }
    let (renew, deadline) = watch::channel(checked + WINDOW);
    let (reply, answer) = oneshot::channel();
    tx.try_send(Admission {
        call,
        device: allowed.device,
        input,
        music_source: allowed.music_source,
        deadline,
        reply,
    })
    .map_err(|_| unavailable())?;
    let answer = answer.await.map_err(|_| unavailable())??;
    tokio::spawn(async move {
        // Start checks on a fixed cadence, not 600ms after the previous check
        // completes. Successful authority is current at transaction commit.
        let mut checks=tokio::time::interval_at(tokio::time::Instant::now()+Duration::from_millis(600),Duration::from_millis(600));
        checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {_=renew.closed()=>break,_=checks.tick()=>{}}
            #[cfg(feature="media-timings")]
            let timing=(Instant::now(),*renew.borrow());
            let result=authority(&config, &headers, call, generation).await;
            #[cfg(feature="media-timings")]
            if let Some(directory)=std::env::var_os("PULCHRA_ACCEPTANCE_TIMINGS") {
                use std::io::Write;
                let now=Instant::now();
                let at=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis();
                let path=std::path::PathBuf::from(directory).join(format!("media-authority-{}.tsv",std::process::id()));
                if let Ok(mut file)=std::fs::OpenOptions::new().append(true).create(true).open(path){
                    let _=writeln!(file,"{} {} {} {}",at,now.duration_since(timing.0).as_micros(),now.saturating_duration_since(timing.1).as_micros(),result.is_ok());
                }
            }
            if result.is_err(){break;}
            if renew.send(Instant::now() + WINDOW).is_err(){break;}
        }
    });
    Ok(Json(answer))
}

fn admit(peers: &mut Vec<Peer>, address: SocketAddr, a: Admission) {
    let now = Instant::now();
    let result = (|| {
        if *a.deadline.borrow() <= now {
            return Err(unavailable());
        }
        let replace = peers
            .iter()
            .position(|p| p.call == a.call && p.device == a.device);
        if peers.len() >= 128 && replace.is_none() {
            return Err(unavailable());
        }
        let sdp = a.input.offer.to_sdp_string();
        let applications=sdp.lines().filter(|line| line.starts_with("m=application")).count();
        if applications>1 || (applications>0 && a.music_source.is_none())
            || sdp.lines().filter(|line| line.starts_with("m=")).count() != a.input.tracks.len()+applications
            || sdp
                .lines()
                .any(|line| line.starts_with("a=ice-lite"))
        {
            return Err(invalid());
        }
        let mut rtc = Rtc::builder().set_ice_lite(true).build(now);
        rtc.add_local_candidate(Candidate::host(address, "udp").map_err(|_| invalid())?)
            .ok_or_else(invalid)?;
        let answer = rtc
            .sdp_api()
            .accept_offer(a.input.offer)
            .map_err(|_| invalid())?;
        let device = human_id("pdev_", &a.device);
        for track in &a.input.tracks {
            use str0m::media::{Direction, MediaKind};
            let media = rtc
                .media(Mid::from(track.mid.as_str()))
                .ok_or_else(invalid)?;
            let kind = match track.kind {
                TrackKind::Audio => MediaKind::Audio,
                TrackKind::Video => MediaKind::Video,
            };
            let direction = if track.source_device == device {
                Direction::RecvOnly
            } else {
                Direction::SendOnly
            };
            if media.kind() != kind || media.direction() != direction {
                return Err(invalid());
            }
        }
        if let Some(index) = replace {
            peers.swap_remove(index);
        }
        peers.push(Peer {
            rtc,
            call: a.call,
            device: a.device,
            generation: a.input.generation,
            tracks: a.input.tracks,
            deadline: a.deadline,
            handshake: now + Duration::from_secs(15),
            connected: false,
            music_source: a.music_source,
            activity: None,
            activity_window: now,
            activity_bytes: 0,
            last_keyframe_request: None,
        });
        Ok(answer)
    })();
    let _ = a.reply.send(result);
}
fn retained(p: &Peer, now: Instant) -> bool {
    p.rtc.is_alive()
        && p.deadline.has_changed().is_ok()
        && (p.connected || now < p.handshake)
}
fn live(p: &Peer, now: Instant) -> bool {
    retained(p,now) && now < *p.deadline.borrow()
}
struct Forward {
    call: [u8; 32],
    generation: u64,
    source: String,
    kind: TrackKind,
    data: MediaData,
}
fn forward(peers: &mut [Peer], f: Forward) {
    for p in peers
        .iter_mut()
        .filter(|p| p.call == f.call && p.generation == f.generation && live(p, Instant::now()))
    {
        if human_id("pdev_", &p.device) == f.source {
            continue;
        }
        let Some(t) = p
            .tracks
            .iter()
            .find(|t| t.kind == f.kind && t.source_device == f.source)
        else {
            continue;
        };
        let mid = Mid::from(t.mid.as_str());
        let Some(w) = p.rtc.writer(mid) else { continue };
        if let Some(pt) = w.match_params(f.data.params) {
            let _ = w.write(pt, f.data.network_time, f.data.time, f.data.data.clone());
        }
    }
}
async fn run(socket: UdpSocket, address: SocketAddr, mut rx: mpsc::Receiver<Admission>) {
    let mut peers = Vec::<Peer>::new();
    let mut buf = [0u8; 2048];
    let mut activity_frames = std::collections::VecDeque::new();
    loop {
        let now = Instant::now();
        // Keep connection state during an in-flight authority refresh. Every
        // packet direction remains gated by live(); denial drops the sender.
        peers.retain(|p| retained(p,now));
        let mut wake = now + Duration::from_secs(60);
        let mut frames = Vec::new();
        let mut keyframes = std::collections::HashSet::new();
        for p in &mut peers {
            let deadline=*p.deadline.borrow();
            wake = wake.min(if deadline>now{deadline}else{now+Duration::from_millis(20)});
            for _ in 0..256 {
                match p.rtc.poll_output() {
                    Ok(Output::Timeout(t)) => {
                        wake = wake.min(t);
                        break;
                    }
                    Ok(Output::Transmit(packet)) => {
                        if live(p, Instant::now()) {
                            let _ = socket.try_send_to(&packet.contents, packet.destination);
                        }
                    }
                    Ok(Output::Event(Event::Connected)) => {
                        p.connected = true;
                        for track in &p.tracks {
                            if track.kind == TrackKind::Video
                                && track.source_device != human_id("pdev_", &p.device)
                            {
                                keyframes.insert((
                                    p.call,
                                    p.generation,
                                    track.source_device.clone(),
                                ));
                            }
                        }
                    }
                    Ok(Output::Event(Event::KeyframeRequest(request))) => {
                        if let Some(track) = p.tracks.iter().find(|t| {
                            t.kind == TrackKind::Video
                                && t.mid == request.mid.to_string()
                                && t.source_device != human_id("pdev_", &p.device)
                        }) {
                            keyframes.insert((p.call, p.generation, track.source_device.clone()));
                        }
                    }
                    Ok(Output::Event(Event::IceConnectionStateChange(
                        IceConnectionState::Disconnected,
                    )))
                    | Err(_) => {
                        p.rtc.disconnect();
                        break;
                    }
                    Ok(Output::Event(Event::MediaData(data))) => {
                        if !live(p,Instant::now()){continue;}
                        let source = human_id("pdev_", &p.device);
                        if let Some(t) = p
                            .tracks
                            .iter()
                            .find(|t| t.mid == data.mid.to_string() && t.source_device == source)
                        {
                            frames.push(Forward {
                                call: p.call,
                                generation: p.generation,
                                source,
                                kind: t.kind,
                                data,
                            });
                        }
                    }
                    Ok(Output::Event(Event::ChannelOpen(id,label))) => {
                        if label!="pulchra.activity.v1" || p.music_source.is_none() || p.activity.is_some(){p.rtc.disconnect();break;}
                        p.activity=Some(id);
                    }
                    Ok(Output::Event(Event::ChannelData(data))) => {
                        if now.duration_since(p.activity_window)>=Duration::from_secs(1){p.activity_window=now;p.activity_bytes=0;}
                        p.activity_bytes+=data.data.len();
                        if p.activity!=Some(data.id) || data.data.len()>65536 || p.activity_bytes>1024*1024 || activity_frames.len()>=128 {p.rtc.disconnect();break;}
                        #[derive(Deserialize)]
                        #[serde(deny_unknown_fields)]
                        struct Packet {target:String,data:String}
                        let Ok(packet)=serde_json::from_slice::<Packet>(&data.data) else {p.rtc.disconnect();break;};
                        let source=human_id("pdev_",&p.device);
                        let Some(bot)=&p.music_source else {p.rtc.disconnect();break;};
                        if &source!=bot && &packet.target!=bot {p.rtc.disconnect();break;}
                        activity_frames.push_back((now,p.call,p.generation,source.clone(),packet.target,serde_json::to_vec(&serde_json::json!({"source":source,"data":packet.data})).unwrap()));
                    }
                    _ => {}
                }
                wake = now;
            }
        }
        for (call, generation, source) in keyframes {
            let Some(publisher) = peers.iter_mut().find(|p| {
                p.call == call
                    && p.generation == generation
                    && human_id("pdev_", &p.device) == source
                    && live(p, Instant::now())
            }) else {
                continue;
            };
            if publisher
                .last_keyframe_request
                .is_some_and(|last| now.duration_since(last) < Duration::from_millis(250))
            {
                continue;
            }
            if let Some(track) = publisher
                .tracks
                .iter()
                .find(|t| t.kind == TrackKind::Video && t.source_device == source)
            {
                if let Some(mut writer) = publisher.rtc.writer(Mid::from(track.mid.as_str())) {
                    if writer
                        .request_keyframe(None, KeyframeRequestKind::Pli)
                        .is_ok()
                    {
                        publisher.last_keyframe_request = Some(now);
                    }
                }
            }
        }
        for f in frames {
            forward(&mut peers, f);
        }
        // SCTP has already acknowledged these reliable messages. Retain a
        // bounded batch while either authority lease is refreshing; never turn
        // an authorization pause into silent application-data loss.
        for _ in 0..activity_frames.len() {
            let Some((created,call,generation,source,target,data))=activity_frames.pop_front() else {break;};
            let Some(sender)=peers.iter().find(|p|p.call==call && p.generation==generation && human_id("pdev_",&p.device)==source) else {continue;};
            let sender_live=live(sender,Instant::now());
            if now.duration_since(created)>Duration::from_secs(10){continue;}
            let Some(p)=peers.iter_mut().find(|p|p.call==call && p.generation==generation && human_id("pdev_",&p.device)==target) else {continue;};
            let delivered=if sender_live && live(p,Instant::now()) {
                p.activity.and_then(|id|p.rtc.channel(id)).is_some_and(|mut channel|matches!(channel.write(false,&data),Ok(true)))
            }else{false};
            if !delivered {activity_frames.push_back((created,call,generation,source,target,data));}
        }
        tokio::select! {
            admission=rx.recv()=>match admission{Some(a)=>admit(&mut peers,address,a),None=>return},
            received=socket.recv_from(&mut buf)=>if let Ok((n,source))=received{
                if let Ok(contents)=buf[..n].try_into(){
                    let input=Input::Receive(Instant::now(),Receive{proto:Protocol::Udp,source,destination:address,contents});
                    if let Some(p)=peers.iter_mut().find(|p|live(p,Instant::now())&&p.rtc.accepts(&input)){
                        if p.rtc.handle_input(input).is_err(){p.rtc.disconnect();}
                    }
                }
            },
            _=tokio::time::sleep_until(wake.into())=>{
                for p in &mut peers{if p.rtc.handle_input(Input::Timeout(Instant::now())).is_err(){p.rtc.disconnect();}}
            }
        }
    }
}
