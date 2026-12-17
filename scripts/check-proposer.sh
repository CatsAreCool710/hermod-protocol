#!/bin/sh
# Compile the actual production surface and both downstream probes. Only
# the two marked probes should fail, for exactly the expected reasons.
set -eu
cd "$(dirname "$0")/.."
export CARGO_TERM_COLOR=never

# First make sure all constructors in the fixture type-check on this lock.
cargo check --locked -p hermod-e2ee --example proposal_methods --example proposer_api
export CLIPPY_CONF_DIR="$PWD/crates/hermod-proposer"
cargo clippy --locked -p hermod-mls -p hermod-proposer --lib -- -F clippy::disallowed_methods -D warnings
cargo clippy --locked -p hermod-e2ee --example proposer_api -- -F clippy::disallowed_methods

failed() {
    printf '%s\n' "$diagnostics" >&2
    echo "unexpected proposer boundary result" >&2
    exit 1
}

if diagnostics=$(cargo clippy --locked -p hermod-e2ee --example proposal_methods -- -F clippy::disallowed_methods 2>&1); then
    failed
fi
for method in ExternalProposal::new_add ExternalProposal::new_group_context_extensions JoinProposal::new; do
    printf '%s\n' "$diagnostics" | grep -F "error: use of a disallowed method \`openmls::messages::external_proposals::$method\`" >/dev/null || failed
done
printf '%s\n' "$diagnostics" | grep -F 'due to 3 previous errors' >/dev/null || failed

if diagnostics=$(cargo rustc --locked -p hermod-e2ee --example proposer_api -- --cfg proposer_api_probe 2>&1); then
    failed
fi
for method in add sign; do
    printf '%s\n' "$diagnostics" | grep -F "error[E0599]: no method named \`$method\` found for reference \`&Proposer\`" >/dev/null || failed
done
printf '%s\n' "$diagnostics" | grep -F "error[E0616]: field \`0\` of struct \`Proposer\` is private" >/dev/null || failed
printf '%s\n' "$diagnostics" | grep -F 'due to 3 previous errors' >/dev/null || failed
echo "Proposer checks passed. Only Remove compiled through the host API."
