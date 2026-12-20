//! All top-level names and nested control operations must be in the wire reference.
use heck::ToSnakeCase;

#[test]
fn the_protocol_reference_names_every_message() {
    let docs = include_str!("../../../docs/protocol.md");
    let messages = include_str!("../../../docs/messages.md");
    let mut missing = Vec::new();
    for (source, names) in [
        (
            include_str!("../src/lib.rs"),
            &["ClientMessage", "ServerMessage", "RoomRequest", "RoomEvent"][..],
        ),
        (
            include_str!("../src/wire.rs"),
            &[
                "AccountRequest",
                "AccountResult",
                "Request",
                "Event",
                "Change",
                "Forwarded",
            ][..],
        ),
    ] {
        let file = syn::parse_file(source).unwrap();
        for name in names {
            let variants = file
                .items
                .iter()
                .find_map(|item| match item {
                    syn::Item::Enum(e) if e.ident == *name => Some(&e.variants),
                    _ => None,
                })
                .expect("update the checked enum list when moving the wire types");
            for v in variants {
                let tag = v.ident.to_string().to_snake_case();
                if matches!(
                    *name,
                    "ClientMessage" | "ServerMessage" | "RoomRequest" | "RoomEvent"
                ) && !messages.contains(&format!("| `{tag}` |"))
                {
                    missing.push(format!("messages.md {name}.{tag}"));
                }
                if !docs.contains(&format!("`{tag}`")) {
                    missing.push(format!("protocol.md {name}.{tag}"));
                }
            }
        }
    }
    assert!(missing.is_empty(), "Missing wire names {missing:?}");
}
