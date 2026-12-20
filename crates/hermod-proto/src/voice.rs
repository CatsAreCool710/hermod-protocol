//! Live voice turn endings. Frame numbers are timing hints only.
use serde::{Deserialize, Deserializer, Serialize};
use std::time::Duration;

/// Upper bound for an incomplete device uplink at its first server.
pub const UPLINK_WAIT: Duration = Duration::from_millis(30);

/// Maximum time a receiver keeps a released stream open for late audio.
pub const TAIL_WAIT: Duration = Duration::from_millis(60);

/// The last packet number is inclusive. Zero identifies a real packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TalkTail {
    FinalSeq(u32),
    Empty,
    Cut,
}

pub(super) fn decode_release<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<(u32, TalkTail), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct End {
        stream: u32,
        tail: TalkTail,
    }
    let e = End::deserialize(input)?;
    Ok((e.stream, e.tail))
}

pub(super) fn decode_link_release<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<(u64, u32, u32, TalkTail, u8), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct End {
        conn: u64,
        stream: u32,
        frames: u32,
        tail: TalkTail,
        recent: u8,
    }
    let e = End::deserialize(input)?;
    let valid = match e.tail {
        TalkTail::FinalSeq(n) => {
            e.recent & 1 != 0
                && e.recent & !PacketWindow::mask(n) == 0
                && e.frames >= e.recent.count_ones()
        }
        TalkTail::Empty | TalkTail::Cut => e.frames == 0 && e.recent == 0,
    };
    if !valid {
        return Err(serde::de::Error::custom("inconsistent voice summary"));
    }
    Ok((e.conn, e.stream, e.frames, e.tail, e.recent))
}

type Refusal = (
    Option<crate::binding::Id>,
    Option<u32>,
    String,
    Option<String>,
    Option<String>,
);
pub(super) fn decode_error<'de, D: Deserializer<'de>>(input: D) -> Result<Refusal, D::Error> {
    #[derive(Deserialize)]
    struct Error {
        edit: Option<crate::binding::Id>,
        press: Option<u32>,
        message: String,
        room: Option<String>,
        request: Option<String>,
    }
    let e = Error::deserialize(input)?;
    if (e.request.as_deref() == Some("talk_start")) != e.press.is_some() {
        return Err(serde::de::Error::custom("a floor refusal needs its press"));
    }
    let editing = matches!(
        e.request.as_deref(),
        Some("set_policy" | "set_admins" | "edit_unknown")
    );
    if editing != e.edit.is_some() || (editing && e.room.is_none()) {
        return Err(serde::de::Error::custom(
            "a channel edit requires its id and room",
        ));
    }
    Ok((e.edit, e.press, e.message, e.room, e.request))
}

// Both the device and federation envelopes go through this variant.
// Serde handles the fields. Only the cross-field rule is specific to us.
pub(super) fn decode_end<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<(String, u32, TalkTail, Option<String>), D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct End {
        room: String,
        stream: u32,
        tail: TalkTail,
        reason: Option<String>,
    }
    let end = End::deserialize(input)?;
    if end.reason.is_some() && end.tail != TalkTail::Cut {
        return Err(serde::de::Error::custom("only a cut can carry a reason"));
    }
    Ok((end.room, end.stream, end.tail, end.reason))
}

/// Receipt of the eight most recent outer packet numbers. A follower
/// counts accepted packets. A device counts only verified audio.
#[derive(Default, Clone, Copy)]
pub struct PacketWindow {
    highest: Option<u32>,
    seen: u8,
}

impl PacketWindow {
    fn mask(last: u32) -> u8 {
        u8::MAX >> (7 - last.min(7))
    }

    /// Bit zero is the largest number. Bit one is its predecessor.
    pub fn recent(&self) -> u8 {
        self.seen
    }

    pub fn contains(&self, seq: u32) -> bool {
        self.highest
            .and_then(|h| h.checked_sub(seq))
            .is_some_and(|d| self.seen & 1u8.checked_shl(d).unwrap_or(0) != 0)
    }

    /// Should an incomplete device uplink wait? A contradictory end
    /// cannot erase a packet or extend a release.
    pub fn missing(&self, last: u32) -> bool {
        self.highest.is_none_or(|n| n <= last) && !self.complete(last)
    }

    /// The peer counts only frames it handed off. Its window can have
    /// holes even on a perfectly ordered voice link.
    pub fn link_complete(&self, last: u32, recent: u8, count: u32, expected: u32) -> bool {
        self.highest.is_some_and(|h| {
            h > last || (h == last && self.seen & recent == recent && count >= expected)
        })
    }

    pub fn record(&mut self, seq: u32) {
        let highest = self.highest.unwrap_or(seq);
        if seq > highest {
            self.seen = self.seen.checked_shl(seq - highest).unwrap_or(0);
        }
        self.highest = Some(highest.max(seq));
        self.seen |= 1u8.checked_shl(highest.saturating_sub(seq)).unwrap_or(0);
    }

    pub fn release(&self) -> TalkTail {
        self.highest.map_or(TalkTail::Empty, TalkTail::FinalSeq)
    }

    /// Call only to decide how long to wait. Never use these numbers
    /// to authenticate, play, order or manufacture frames.
    pub fn complete(&self, last: u32) -> bool {
        let mask = Self::mask(last);
        self.highest == Some(last) && self.seen & mask == mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AudioDown, AudioUp, RoomEvent, ServerMessage, federation::LinkFrame};
    use serde_json::json;

    #[test]
    fn upstream_controls_bind_exact_grants_and_presses() {
        use crate::{ClientMessage, RoomRequest};
        for (msg, value) in [
            (
                RoomRequest::TalkEnd {
                    stream: 7,
                    tail: TalkTail::FinalSeq(0),
                },
                json!({"type":"talk_end","stream":7,"tail":{"final_seq":0}}),
            ),
            (
                RoomRequest::TalkCancel { press: 12 },
                json!({"type":"talk_cancel","press":12}),
            ),
            (
                RoomRequest::TalkEnd {
                    stream: 0,
                    tail: TalkTail::Empty,
                },
                json!({"type":"talk_end","stream":0,"tail":"empty"}),
            ),
            (
                RoomRequest::TalkEnd {
                    stream: 3,
                    tail: TalkTail::Cut,
                },
                json!({"type":"talk_end","stream":3,"tail":"cut"}),
            ),
        ] {
            assert_eq!(serde_json::to_value(&msg).unwrap(), value);
            assert_eq!(serde_json::from_value::<RoomRequest>(value).unwrap(), msg);
        }
        for bad in [
            json!({"type":"talk_end"}),
            json!({"type":"talk_end","stream":7}),
            json!({"type":"talk_cancel"}),
            json!({"type":"talk_end","stream":7,"tail":"cut","reason":"x"}),
            json!({"type":"talk_end","stream":7,"tail":{"final_seq":-1}}),
            json!({"type":"talk_end","stream":7,"tail":{"final_seq":4294967296_u64}}),
        ] {
            assert!(serde_json::from_value::<RoomRequest>(bad).is_err());
        }
        let echo = json!({"type":"echo_end","stream":2147483655_u32,"tail":{"final_seq":0}});
        assert_eq!(
            serde_json::from_value::<ClientMessage>(echo).unwrap(),
            ClientMessage::EchoEnd {
                stream: 2147483655,
                tail: TalkTail::FinalSeq(0)
            }
        );
        for request in ["talk_start", "message"] {
            let mut err = json!({"type":"error","request":request,"message":"refused"});
            assert_eq!(
                serde_json::from_value::<RoomEvent>(err.clone()).is_err(),
                request == "talk_start"
            );
            err["press"] = json!(3);
            assert_eq!(
                serde_json::from_value::<RoomEvent>(err).is_ok(),
                request == "talk_start"
            );
        }
        assert_eq!(
            AudioUp::decode(
                &AudioUp {
                    stream: u32::MAX,
                    seq: u32::MAX,
                    payload: vec![0; crate::MAX_AUDIO_PAYLOAD]
                }
                .encode()
            )
            .unwrap()
            .stream,
            u32::MAX
        );
    }

    #[test]
    fn a_sparse_link_summary_waits_for_the_actual_final_packets() {
        let mut window = PacketWindow::default();
        assert!(window.missing(0));
        for n in [40, 9, 40] {
            window.record(n);
        }
        assert!(window.contains(40));
        assert!(!window.link_complete(42, 5, 3, 3));
        window.record(42);
        assert_eq!(window.recent(), 5);
        assert!(!window.link_complete(42, 5, 2, 3));
        assert!(window.link_complete(42, 5, 3, 3));
        assert!(window.missing(42));
        assert!(!window.missing(39));
        assert!(!window.contains(u32::MAX));
        assert!(window.missing(u32::MAX));
        for (frames, tail, recent, valid) in [
            (3, json!({"final_seq":42}), 5, true),
            (3, json!({"final_seq":42}), 4, false),
            (3, json!({"final_seq":0}), 3, false),
            (1, json!({"final_seq":1}), 3, false),
            (1, json!("empty"), 0, false),
            (0, json!("cut"), 1, false),
            (0, json!("empty"), 0, true),
        ] {
            let frame = json!({"type":"talk_end","conn":3,"stream":73,"frames":frames,"tail":tail,"recent":recent});
            assert_eq!(serde_json::from_value::<LinkFrame>(frame).is_ok(), valid);
        }
    }

    #[test]
    fn both_envelopes_require_the_same_end() {
        for (tail, value) in [
            (TalkTail::Empty, json!("empty")),
            (TalkTail::Cut, json!("cut")),
            (TalkTail::FinalSeq(0), json!({"final_seq":0})),
            (TalkTail::FinalSeq(42), json!({"final_seq":42})),
            (
                TalkTail::FinalSeq(u32::MAX),
                json!({"final_seq":4294967295_u64}),
            ),
        ] {
            let event = RoomEvent::TalkEnded {
                room: "r".into(),
                stream: 7,
                tail,
                reason: None,
            };
            let expected = json!({"type":"talk_ended","room":"r","stream":7,"tail":value});
            assert_eq!(serde_json::to_value(&event).unwrap(), expected);
            let app = ServerMessage::Room {
                event: event.clone(),
            };
            let link = LinkFrame::Events { to: vec![1], event };
            assert_eq!(
                serde_json::from_str::<ServerMessage>(&app.to_json()).unwrap(),
                app
            );
            assert_eq!(
                serde_json::from_slice::<LinkFrame>(&serde_json::to_vec(&link).unwrap()).unwrap(),
                link
            );
        }
        let mut end = json!({"type":"talk_ended","room":"r","stream":7});
        let rejected = |event: &serde_json::Value| {
            assert!(
                serde_json::from_value::<ServerMessage>(json!({"type":"room","event":event}))
                    .is_err()
            );
            assert!(
                serde_json::from_value::<LinkFrame>(
                    json!({"type":"events","to":[1],"event":event})
                )
                .is_err()
            );
        };
        rejected(&end);
        for bad in [
            json!(null),
            json!("other"),
            json!(0),
            json!({"final_seq":-1}),
            json!({"final_seq":4294967296_u64}),
            json!({"final_seq":1,"cut":true}),
        ] {
            end["tail"] = bad;
            rejected(&end);
        }
        end["reason"] = json!("paused");
        for bad in [json!("empty"), json!({"final_seq":1})] {
            end["tail"] = bad;
            rejected(&end);
        }
        end["tail"] = json!("cut");
        assert!(serde_json::from_value::<RoomEvent>(end).is_ok());
    }

    #[test]
    fn the_window_is_bounded_and_counts_distinct_packets() {
        let mut seen = PacketWindow::default();
        assert_eq!(seen.release(), TalkTail::Empty);
        assert!(!seen.complete(0));
        seen.record(0);
        assert!(seen.complete(0));
        for n in [35, 37, 38, 39, 40, 41, 42, 42, 34] {
            seen.record(n);
        }
        assert!(!seen.complete(42));
        seen.record(36);
        assert!(seen.complete(42));
        assert_eq!(seen.release(), TalkTail::FinalSeq(42));
        seen.record(u32::MAX);
        seen.record(0);
        assert!(!seen.complete(u32::MAX));
        for n in 1..8 {
            seen.record(u32::MAX - n);
        }
        assert!(seen.complete(u32::MAX));
        assert_eq!(seen.release(), TalkTail::FinalSeq(u32::MAX));
    }

    #[test]
    fn both_directions_name_the_granted_stream() {
        assert_eq!(
            AudioUp {
                stream: 7,
                seq: 42,
                payload: vec![9]
            }
            .encode(),
            [3, 0, 0, 0, 7, 0, 0, 0, 42, 9]
        );
        assert_eq!(
            AudioDown {
                stream: 7,
                seq: 42,
                payload: vec![9]
            }
            .encode(),
            [2, 0, 0, 0, 7, 0, 0, 0, 42, 9]
        );
    }
}
