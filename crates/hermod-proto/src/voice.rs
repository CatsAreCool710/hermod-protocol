//! Live voice turn endings. Frame numbers are timing hints only.
use serde::{Deserialize, Deserializer, Serialize};
use std::time::Duration;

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
        let mask = u8::MAX >> (7 - last.min(7));
        self.highest == Some(last) && self.seen & mask == mask
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AudioDown, AudioUp, RoomEvent, ServerMessage, federation::LinkFrame};
    use serde_json::json;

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
    fn end_hints_add_no_audio_bytes() {
        assert_eq!(
            AudioUp {
                seq: 42,
                payload: vec![9]
            }
            .encode(),
            [1, 0, 0, 0, 42, 9]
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
