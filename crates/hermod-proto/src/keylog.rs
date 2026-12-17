//! Key transparency: each server's append-only log of its accounts' key
//! events, so that a server cannot show one person a key or a device
//! list that it hides from the account's own devices, or show two people
//! different logs, without being caught.
//!
//! - A server logs its proposer key and each local account's published keys
//!   ([`Entry::Identity`]) and each signed device list it takes
//!   ([`Entry::Devices`]). The first entry ([`Entry::Start`]) names the
//!   log's domain and its VRF key.
//! - The log is the Merkle tree of RFC 9162 (section 2.1) with SHA-256,
//!   through the `ct-merkle` crate. After each change the server signs a
//!   [`TreeHead`] with its server key.
//! - Entries name an account by a [tag](Tagger): the hash of a VRF's
//!   output (the ECVRF-RISTRETTO255-SHA512 suite, through the `vrf-r255`
//!   crate) over its address. Anyone with the address and the proof can
//!   check a tag; nobody can make one without the server's VRF key. So
//!   the log does not say whose keys changed, and the server gives one
//!   tag for one address.
//! - A directory answer carries a [`LogProof`]: its keys and list are in
//!   the log, and the log only grew since the asker last saw it.
//! - An account's own devices read every new entry of their server's log
//!   with a [`Frontier`], and check that each entry under their tag is
//!   one their account made.
//! - Epoch marks carry heads, so members compare the logs they were
//!   shown.

use crate::federation::ServerKey;
use crate::keys::{self, IdentityInfo, SignedDeviceList};
use ct_merkle::{ConsistencyProof, InclusionProof, RootHash, mem_backed_tree::MemoryBackedTree};
use serde::{Deserialize, Serialize};
use sha2_11::Digest;

/// The hash of the log's tree, as `ct-merkle` takes it.
type Sha256 = sha2_11::Sha256;

/// Largest entry, in bytes.
pub const MAX_ENTRY: usize = 512;

/// Most entries in one answer to [`crate::RoomRequest::LogEntries`].
pub const MAX_ENTRIES_PAGE: usize = 1000;

/// Most hashes in one proof, and in a frontier: a tree of more than
/// 2^64 entries cannot be.
pub const MAX_PROOF_HASHES: usize = 64;

/// Bytes in a VRF proof ([`Tagger`]).
pub const VRF_PROOF_LEN: usize = 80;

/// Most heads one epoch mark carries.
pub const MAX_MARK_HEADS: usize = 8;

mod proposer;
pub use proposer::{
    Discovery, KeyStatus, Latest, Lookup, Proposer, ProposerProof, VerifiedProposer,
};

/// One entry of a server's key log, as JSON. The log keeps and hands out
/// the bytes exactly as made, and the tree hashes those.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Entry {
    /// The first entry of a log, and only the first.
    Start {
        /// The server's domain.
        domain: String,
        /// The public key of the VRF that makes the log's tags.
        #[serde(with = "serde_with::As::<crate::B64>")]
        vrf_key: Vec<u8>,
        /// When the log began, seconds since 1970.
        at: i64,
    },
    /// For the whole server. No account tag and no room information.
    Proposer { proposer: Proposer },
    /// Commitment to a home-signed retirement. Never include holdings
    /// or identity keys in the public log.
    Retirement {
        #[serde(with = "serde_with::As::<crate::B64>")]
        tag: Vec<u8>,
        event: crate::record::Digest,
        at: i64,
    },
    /// An account published keys: its first, or new ones.
    Identity {
        #[serde(with = "serde_with::As::<crate::B64>")]
        tag: Vec<u8>,
        /// [`identity_hash`] of what it published.
        #[serde(with = "serde_with::As::<crate::B64>")]
        identity: Vec<u8>,
        at: i64,
    },
    /// The server took a new signed device list for an account.
    Devices {
        #[serde(with = "serde_with::As::<crate::B64>")]
        tag: Vec<u8>,
        /// The list's version.
        version: u64,
        /// [`device_list_hash`] of the list as signed.
        #[serde(with = "serde_with::As::<crate::B64>")]
        list: Vec<u8>,
        at: i64,
    },
}

impl Entry {
    /// The bytes the log keeps.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("an entry is always JSON")
    }

    /// The entry in `bytes`, if it is one and well formed.
    pub fn from_bytes(bytes: &[u8]) -> Option<Entry> {
        if bytes.len() > MAX_ENTRY {
            return None;
        }
        let entry: Entry = serde_json::from_slice(bytes).ok()?;
        let good = match &entry {
            Entry::Start {
                domain, vrf_key, ..
            } => !domain.is_empty() && vrf_key.len() == 32,
            Entry::Proposer { proposer } => proposer.valid(),
            Entry::Retirement { tag, .. } => tag.len() == 32,
            Entry::Identity { tag, identity, .. } => tag.len() == 32 && identity.len() == 32,
            Entry::Devices { tag, list, .. } => tag.len() == 32 && list.len() == 32,
        };
        good.then_some(entry)
    }

    /// The account tag the entry is under, if it is about an account.
    pub fn tag(&self) -> Option<&[u8]> {
        match self {
            Entry::Start { .. } | Entry::Proposer { .. } => None,
            Entry::Retirement { tag, .. }
            | Entry::Identity { tag, .. }
            | Entry::Devices { tag, .. } => Some(tag),
        }
    }
}

/// What an [`Entry::Identity`] holds of an account's published keys.
pub fn identity_hash(identity: &IdentityInfo) -> [u8; 32] {
    keys::hashed(
        "key log identity",
        &[
            &identity.identity_key,
            &identity.inbox_key,
            &identity.signature,
        ],
    )
}

/// What an [`Entry::Devices`] holds of a signed device list.
pub fn device_list_hash(list: &SignedDeviceList) -> [u8; 32] {
    keys::hashed("key log device list", &[&list.list, &list.signature])
}

/// What the VRF is run over for an account: its address, as
/// [`crate::address_key`] spells it.
fn vrf_input(address: &str) -> Vec<u8> {
    keys::signed("key log tag", &[address.as_bytes()])
}

/// An account's tag, from the VRF's output.
fn tag_of(output: &[u8]) -> [u8; 32] {
    keys::hashed("key log tag output", &[output])
}

/// A server's VRF key, which makes its log's tags.
pub struct Tagger(vrf_r255::SecretKey);

impl Tagger {
    /// A new key.
    pub fn generate() -> Tagger {
        Tagger(vrf_r255::SecretKey::generate(rand::rngs::OsRng))
    }

    /// A stored key.
    pub fn from_bytes(bytes: &[u8]) -> Option<Tagger> {
        let bytes: [u8; 32] = bytes.try_into().ok()?;
        Option::from(vrf_r255::SecretKey::from_bytes(bytes)).map(Tagger)
    }

    /// The key to store, which the server keeps secret.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes())
    }

    /// The public key, for the log's [`Entry::Start`].
    pub fn public_key(&self) -> [u8; 32] {
        vrf_r255::PublicKey::from(self.0).to_bytes()
    }

    /// The tag of `address` and the proof of it.
    pub fn tag(&self, address: &str) -> ([u8; 32], Vec<u8>) {
        let input = vrf_input(address);
        let proof = self.0.prove(&input);
        let output =
            Option::<[u8; 64]>::from(vrf_r255::PublicKey::from(self.0).verify(&input, &proof))
                .expect("a proof the key just made checks out");
        (tag_of(&output), proof.to_bytes().to_vec())
    }
}

/// Whether `tag` is the tag of `address` under VRF key `vrf_key`, by
/// `proof`.
pub fn check_tag(vrf_key: &[u8], address: &str, tag: &[u8], proof: &[u8]) -> bool {
    let (Ok(key), Ok(proof)) = (
        <[u8; 32]>::try_from(vrf_key),
        <[u8; VRF_PROOF_LEN]>::try_from(proof),
    ) else {
        return false;
    };
    let (Some(key), Some(proof)) = (
        vrf_r255::PublicKey::from_bytes(key),
        vrf_r255::Proof::from_bytes(proof),
    ) else {
        return false;
    };
    Option::<[u8; 64]>::from(key.verify(&vrf_input(address), &proof))
        .is_some_and(|output| tag_of(&output).as_slice() == tag)
}

/// A server's word on its log: this many entries, with this root, at
/// this time, signed with its server key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeHead {
    pub domain: String,
    pub size: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub root: Vec<u8>,
    /// Seconds since 1970.
    pub at: i64,
    /// The id of the server key that signed it ([`ServerKey::id`]).
    pub key: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl TreeHead {
    /// What the server key signs, under the label `tree head`.
    pub fn signed_message(domain: &str, size: u64, root: &[u8], at: i64) -> Vec<u8> {
        keys::signed(
            "tree head",
            &[
                domain.as_bytes(),
                &size.to_be_bytes(),
                root,
                &at.to_be_bytes(),
            ],
        )
    }

    /// Whether `domain`'s server signed this head with one of `keys`, the
    /// keys it publishes, before that key expired.
    pub fn holds(&self, domain: &str, keys: &[ServerKey]) -> bool {
        crate::same_domain(&self.domain, domain)
            && self.root.len() == 32
            && keys.iter().any(|k| {
                k.id == self.key
                    && k.valid_at(self.at)
                    && keys::verify(
                        &k.key,
                        &Self::signed_message(&self.domain, self.size, &self.root, self.at),
                        &self.signature,
                    )
            })
    }

    /// The same log, at the same size, with another root: the server
    /// signed two logs. Both heads must hold.
    pub fn forks(&self, other: &TreeHead) -> bool {
        crate::same_domain(&self.domain, &other.domain)
            && self.size == other.size
            && self.root != other.root
    }

    fn root_hash(&self) -> Option<RootHash<Sha256>> {
        let root = sha2_11::digest::Output::<Sha256>::try_from(self.root.as_slice()).ok()?;
        Some(RootHash::new(root, self.size))
    }
}

/// An entry and the proof that it is in a log, at `index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inclusion {
    pub index: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub entry: Vec<u8>,
    #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
    pub path: Vec<Vec<u8>>,
}

impl Inclusion {
    /// The entry, if it is at `index` of the log that `head` signs.
    pub fn open(&self, head: &TreeHead) -> Option<Entry> {
        let root = head.root_hash()?;
        let proof = InclusionProof::<Sha256>::from_bytes(joined(&self.path)?);
        root.verify_inclusion(&self.entry, self.index, &proof)
            .ok()?;
        Entry::from_bytes(&self.entry)
    }
}

/// The hashes of a proof, one after another, if each is a hash and
/// there are not too many.
fn joined(hashes: &[Vec<u8>]) -> Option<Vec<u8>> {
    (hashes.len() <= MAX_PROOF_HASHES && hashes.iter().all(|h| h.len() == 32))
        .then(|| hashes.concat())
}

/// Whether the log that `new` signs is the log that `old` signs with
/// entries added, by `proof` (RFC 9162, section 2.1.4). Both heads must
/// hold.
pub fn consistent(old: &TreeHead, new: &TreeHead, proof: &[Vec<u8>]) -> bool {
    if !crate::same_domain(&old.domain, &new.domain) || old.size > new.size {
        return false;
    }
    if old.size == new.size {
        return proof.is_empty() && old.root == new.root;
    }
    if old.size == 0 {
        return proof.is_empty();
    }
    let (Some(old_root), Some(new_root), Some(bytes)) =
        (old.root_hash(), new.root_hash(), joined(proof))
    else {
        return false;
    };
    let Ok(proof) = ConsistencyProof::<Sha256>::try_from_bytes(bytes) else {
        return false;
    };
    new_root.verify_consistency(&old_root, &proof).is_ok()
}

/// What a directory answer carries from the account's server's log
/// ([`crate::RoomEvent::DirectoryEntry`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogProof {
    /// The log's newest head.
    pub head: TreeHead,
    /// The account's tag, and the VRF's proof of it.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub tag: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub vrf_proof: Vec<u8>,
    /// The entry for the keys given.
    pub identity: Inclusion,
    /// The entry for the device list given, if there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Inclusion>,
    /// From the size the asker gave ([`crate::RoomRequest::Directory`])
    /// to the head.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        with = "serde_with::As::<Vec<crate::B64>>"
    )]
    pub consistency: Vec<Vec<u8>>,
    /// The log's first entry, when the asker gave no size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<Inclusion>,
}

/// What a device keeps of a server's log: its VRF key, from its first
/// entry, and the newest head it checked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownLog {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub vrf_key: Vec<u8>,
    pub head: TreeHead,
}

/// Why a [`LogProof`] does not check out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogProblem {
    /// The head is not signed by a key the domain publishes.
    BadHead,
    /// There is no checked first entry, for a log not seen before.
    NoStart,
    /// The tag is not the address's.
    BadTag,
    /// The keys or the list given are not in the log under the tag.
    NotLogged,
    /// The head does not follow from the one kept: the log went back.
    WentBack,
}

impl LogProof {
    /// Checks the proof for `address`, an account on `domain`, whose
    /// answer gave `identity` and `list`, against `keys`, the keys
    /// `domain` publishes, and `known`, what the device kept of the log.
    /// Gives what to keep now.
    pub fn check(
        &self,
        domain: &str,
        address: &str,
        identity: &IdentityInfo,
        list: Option<&SignedDeviceList>,
        keys: &[ServerKey],
        known: Option<&KnownLog>,
    ) -> Result<KnownLog, LogProblem> {
        if !self.head.holds(domain, keys) {
            return Err(LogProblem::BadHead);
        }
        let vrf_key = match known {
            Some(known) => known.vrf_key.clone(),
            None => match self.start.as_ref().filter(|s| s.index == 0) {
                Some(start) => match start.open(&self.head) {
                    Some(Entry::Start {
                        domain: of,
                        vrf_key,
                        ..
                    }) if crate::same_domain(&of, domain) => vrf_key,
                    _ => return Err(LogProblem::NoStart),
                },
                None => return Err(LogProblem::NoStart),
            },
        };
        if !check_tag(&vrf_key, address, &self.tag, &self.vrf_proof) {
            return Err(LogProblem::BadTag);
        }
        let identity_logged = matches!(
            self.identity.open(&self.head),
            Some(Entry::Identity { tag, identity: hash, .. })
                if tag == self.tag && hash == identity_hash(identity)
        );
        let list_logged = match (list, &self.devices) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(list), Some(devices)) => {
                let version = serde_json::from_slice::<keys::DeviceList>(&list.list)
                    .ok()
                    .map(|l| l.version);
                matches!(
                    devices.open(&self.head),
                    Some(Entry::Devices { tag, version: v, list: hash, .. })
                        if tag == self.tag
                            && Some(v) == version
                            && hash == device_list_hash(list)
                )
            }
        };
        if !identity_logged || !list_logged {
            return Err(LogProblem::NotLogged);
        }
        if let Some(known) = known
            && !consistent(&known.head, &self.head, &self.consistency)
        {
            return Err(LogProblem::WentBack);
        }
        Ok(KnownLog {
            vrf_key,
            head: self.head.clone(),
        })
    }
}

/// The roots of the full subtrees a log of `size` entries is made of,
/// largest first: enough to work out its root, and the root after more
/// entries are added, without the entries before.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frontier {
    pub size: u64,
    #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
    pub hashes: Vec<Vec<u8>>,
}

fn leaf_hash(entry: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(entry);
    h.finalize().to_vec()
}

fn node_hash(left: &[u8], right: &[u8]) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().to_vec()
}

impl Frontier {
    /// A frontier as given, if it has the right number of hashes for its
    /// size.
    pub fn checked(self) -> Option<Frontier> {
        (self.hashes.len() == self.size.count_ones() as usize
            && self.hashes.iter().all(|h| h.len() == 32))
        .then_some(self)
    }

    /// Adds an entry at the end.
    pub fn push(&mut self, entry: &[u8]) {
        let mut hash = leaf_hash(entry);
        // Each full subtree of the same size as the one being added merges
        // with it, as a carry does when adding one in binary.
        let mut carries = self.size.trailing_ones();
        while carries > 0 {
            let left = self.hashes.pop().expect("one hash for each bit set");
            hash = node_hash(&left, &hash);
            carries -= 1;
        }
        self.hashes.push(hash);
        self.size += 1;
    }

    /// The log's root at this size (RFC 9162, section 2.1.1).
    pub fn root(&self) -> Vec<u8> {
        let mut hashes = self.hashes.iter().rev();
        match hashes.next() {
            None => Sha256::digest([]).to_vec(),
            Some(last) => hashes.fold(last.clone(), |acc, h| node_hash(h, &acc)),
        }
    }

    /// Whether this is the log `head` signs.
    pub fn matches(&self, head: &TreeHead) -> bool {
        self.size == head.size && self.root() == head.root
    }
}

/// A log as its server keeps it: the entries, the tree over them and the
/// frontier at its end.
#[derive(Default)]
pub struct Log {
    tree: MemoryBackedTree<Sha256, Vec<u8>>,
    frontier: Frontier,
}

impl Log {
    pub fn new() -> Log {
        Log::default()
    }

    /// Adds an entry at the end.
    pub fn push(&mut self, entry: Vec<u8>) {
        self.frontier.push(&entry);
        self.tree.push(entry);
    }

    pub fn size(&self) -> u64 {
        self.tree.len()
    }

    pub fn root(&self) -> Vec<u8> {
        self.tree.root().as_bytes().to_vec()
    }

    pub fn frontier(&self) -> &Frontier {
        &self.frontier
    }

    /// The entries from `from`, at most `most`.
    pub fn entries(&self, from: u64, most: usize) -> Vec<Vec<u8>> {
        let from = usize::try_from(from).unwrap_or(usize::MAX);
        self.tree
            .items()
            .iter()
            .skip(from)
            .take(most)
            .cloned()
            .collect()
    }

    /// The entry at `index` with the proof that it is in the log as it
    /// is now.
    pub fn inclusion(&self, index: u64) -> Option<Inclusion> {
        let i = usize::try_from(index).ok()?;
        let entry = self.tree.get(i)?.clone();
        let proof = self.tree.prove_inclusion(i);
        Some(Inclusion {
            index,
            entry,
            path: proof.as_bytes().chunks(32).map(<[u8]>::to_vec).collect(),
        })
    }

    /// The proof that the log as it is now follows from the log at
    /// `from` entries.
    pub fn consistency(&self, from: u64) -> Option<Vec<Vec<u8>>> {
        let size = self.size();
        if from > size {
            return None;
        }
        if from == 0 || from == size {
            return Some(Vec::new());
        }
        let added = usize::try_from(size - from).ok()?;
        let proof = self.tree.prove_consistency(added);
        Some(proof.as_bytes().chunks(32).map(<[u8]>::to_vec).collect())
    }

    /// The head of the log as it is now, signed by `sign` with key `key`.
    pub fn head(
        &self,
        domain: &str,
        at: i64,
        key: &str,
        sign: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> TreeHead {
        let root = self.root();
        let signature = sign(&TreeHead::signed_message(domain, self.size(), &root, at));
        TreeHead {
            domain: domain.to_string(),
            size: self.size(),
            root,
            at,
            key: key.to_string(),
            signature,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const DOMAIN: &str = "example.org";

    fn server() -> (SigningKey, Vec<ServerKey>) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let published = vec![ServerKey {
            id: "k1".into(),
            key: key.verifying_key().to_bytes().to_vec(),
            generation: 1,
            since: 0,
            expires: i64::MAX,
        }];
        (key, published)
    }

    fn head(log: &Log, key: &SigningKey) -> TreeHead {
        log.head(DOMAIN, 100, "k1", |m| key.sign(m).to_bytes().to_vec())
    }

    fn hex(s: &str) -> Vec<u8> {
        base16ct::lower::decode_vec(s).unwrap()
    }

    /// The test vectors of RFC 9162's reference code (the leaves and
    /// roots of transparency-dev's merkle tests): the tree is the RFC's.
    #[test]
    fn roots_are_those_of_rfc_9162() {
        let leaves: Vec<Vec<u8>> = [
            "",
            "00",
            "10",
            "2021",
            "3031",
            "40414243",
            "5051525354555657",
            "606162636465666768696a6b6c6d6e6f",
        ]
        .iter()
        .map(|l| hex(l))
        .collect();
        let roots = [
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
            "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
            "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
            "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
            "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
            "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
            "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
        ];
        assert_eq!(
            Frontier::default().root(),
            hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        let mut log = Log::new();
        for (leaf, root) in leaves.into_iter().zip(roots) {
            log.push(leaf);
            assert_eq!(log.root(), hex(root), "size {}", log.size());
            assert_eq!(log.frontier().root(), hex(root), "size {}", log.size());
        }
    }

    /// The frontier works out the same root as the tree at every size,
    /// and a frontier given at one size goes on to the next.
    #[test]
    fn a_frontier_follows_the_tree() {
        let mut log = Log::new();
        for i in 0..300u32 {
            log.push(i.to_be_bytes().to_vec());
            assert_eq!(log.frontier().root(), log.root(), "size {}", log.size());
        }
        let mut given = log.frontier().clone().checked().unwrap();
        for i in 300..333u32 {
            log.push(i.to_be_bytes().to_vec());
            given.push(&i.to_be_bytes());
        }
        assert_eq!(given.root(), log.root());
        let wrong = Frontier {
            size: 5,
            hashes: vec![vec![0; 32]],
        };
        assert!(wrong.checked().is_none());
    }

    #[test]
    fn proofs_check_against_heads_and_nothing_else() {
        let (key, keys) = server();
        let mut log = Log::new();
        for i in 0..20u8 {
            log.push(vec![i; 10]);
        }
        let old = head(&log, &key);
        assert!(old.holds(DOMAIN, &keys));
        assert!(!old.holds("example.net", &keys));
        for i in 20..37u8 {
            log.push(vec![i; 10]);
        }
        let new = head(&log, &key);
        let proof = log.consistency(old.size).unwrap();
        assert!(consistent(&old, &new, &proof));
        assert!(!consistent(&new, &old, &proof));
        // Another log, of the same size, is not consistent, and forks.
        let mut other = Log::new();
        for i in 0..20u8 {
            other.push(vec![i + 1; 10]);
        }
        let forked = head(&other, &key);
        assert!(forked.forks(&old));
        assert!(!consistent(&forked, &new, &proof));
        // Each entry is where the proof says.
        let inclusion = log.inclusion(25).unwrap();
        assert_eq!(inclusion.entry, vec![25; 10]);
        assert!(Inclusion::open(&inclusion, &new).is_none(), "not an entry");
        let mut moved = inclusion.clone();
        moved.index = 24;
        let real = Log::new();
        assert_eq!(real.size(), 0);
        assert!(
            ct_merkle::RootHash::<Sha256>::new(
                sha2_11::digest::Output::<Sha256>::try_from(new.root.as_slice()).unwrap(),
                new.size
            )
            .verify_inclusion(
                &inclusion.entry,
                inclusion.index,
                &InclusionProof::from_bytes(inclusion.path.concat())
            )
            .is_ok()
        );
        assert!(
            ct_merkle::RootHash::<Sha256>::new(
                sha2_11::digest::Output::<Sha256>::try_from(new.root.as_slice()).unwrap(),
                new.size
            )
            .verify_inclusion(
                &moved.entry,
                moved.index,
                &InclusionProof::from_bytes(moved.path.concat())
            )
            .is_err()
        );
    }

    #[test]
    fn a_tag_is_the_addresss_and_no_others() {
        let tagger = Tagger::generate();
        let key = tagger.public_key();
        let (tag, proof) = tagger.tag("kim@example.org");
        assert!(check_tag(&key, "kim@example.org", &tag, &proof));
        assert!(!check_tag(&key, "sam@example.org", &tag, &proof));
        let (sams, _) = tagger.tag("sam@example.org");
        assert!(!check_tag(&key, "kim@example.org", &sams, &proof));
        // The same tag every time, from a stored key too.
        let stored = Tagger::from_bytes(tagger.to_bytes().as_slice()).unwrap();
        assert_eq!(stored.tag("kim@example.org").0, tag);
        // Another server's key makes another tag.
        assert!(!check_tag(
            &Tagger::generate().public_key(),
            "kim@example.org",
            &tag,
            &proof
        ));
    }

    /// A log with a start entry and Kim's keys and list, as a server
    /// keeps one.
    struct Server {
        key: SigningKey,
        keys: Vec<ServerKey>,
        tagger: Tagger,
        log: Log,
    }

    fn identity(seed: u8) -> IdentityInfo {
        let key = SigningKey::from_bytes(&[seed; 32]);
        let inbox = vec![seed; 32];
        IdentityInfo {
            identity_key: key.verifying_key().to_bytes().to_vec(),
            signature: key
                .sign(&IdentityInfo::signed_message(&inbox))
                .to_bytes()
                .to_vec(),
            inbox_key: inbox,
        }
    }

    fn device_list(version: u64) -> SignedDeviceList {
        SignedDeviceList {
            list: serde_json::to_vec(&keys::DeviceList {
                address: "kim@example.org".into(),
                version,
                devices: Vec::new(),
            })
            .unwrap(),
            signature: vec![version as u8; 64],
        }
    }

    impl Server {
        fn new() -> Server {
            let (key, keys) = server();
            let tagger = Tagger::generate();
            let mut log = Log::new();
            log.push(
                Entry::Start {
                    domain: DOMAIN.into(),
                    vrf_key: tagger.public_key().to_vec(),
                    at: 1,
                }
                .to_bytes(),
            );
            Server {
                key,
                keys,
                tagger,
                log,
            }
        }

        fn log_identity(&mut self, address: &str, identity: &IdentityInfo) -> u64 {
            self.log.push(
                Entry::Identity {
                    tag: self.tagger.tag(address).0.to_vec(),
                    identity: identity_hash(identity).to_vec(),
                    at: 2,
                }
                .to_bytes(),
            );
            self.log.size() - 1
        }

        fn log_list(&mut self, address: &str, list: &SignedDeviceList, version: u64) -> u64 {
            self.log.push(
                Entry::Devices {
                    tag: self.tagger.tag(address).0.to_vec(),
                    version,
                    list: device_list_hash(list).to_vec(),
                    at: 3,
                }
                .to_bytes(),
            );
            self.log.size() - 1
        }

        fn proof(
            &self,
            address: &str,
            identity: u64,
            list: Option<u64>,
            since: Option<u64>,
        ) -> LogProof {
            let (tag, vrf_proof) = self.tagger.tag(address);
            LogProof {
                head: head(&self.log, &self.key),
                tag: tag.to_vec(),
                vrf_proof,
                identity: self.log.inclusion(identity).unwrap(),
                devices: list.map(|i| self.log.inclusion(i).unwrap()),
                consistency: since
                    .map(|s| self.log.consistency(s).unwrap())
                    .unwrap_or_default(),
                start: since.is_none().then(|| self.log.inclusion(0).unwrap()),
            }
        }
    }

    #[test]
    fn a_directory_answer_checks_out_only_as_logged() {
        let mut server = Server::new();
        let kim = identity(1);
        let list = device_list(1);
        let at = server.log_identity("kim@example.org", &kim);
        let listed = server.log_list("kim@example.org", &list, 1);
        let proof = server.proof("kim@example.org", at, Some(listed), None);
        let known = proof
            .check(
                DOMAIN,
                "kim@example.org",
                &kim,
                Some(&list),
                &server.keys,
                None,
            )
            .unwrap();
        assert_eq!(known.head.size, 3);

        // Keys that are not the ones logged.
        assert_eq!(
            proof.check(
                DOMAIN,
                "kim@example.org",
                &identity(2),
                Some(&list),
                &server.keys,
                None
            ),
            Err(LogProblem::NotLogged)
        );
        // A list that is not the one logged.
        assert_eq!(
            proof.check(
                DOMAIN,
                "kim@example.org",
                &kim,
                Some(&device_list(2)),
                &server.keys,
                None
            ),
            Err(LogProblem::NotLogged)
        );
        // Kim's entries given for Sam.
        assert_eq!(
            proof.check(
                DOMAIN,
                "sam@example.org",
                &kim,
                Some(&list),
                &server.keys,
                None
            ),
            Err(LogProblem::BadTag)
        );
        // Sam's keys logged under Sam's tag, given as Kim's.
        let sam = identity(3);
        let sams = server.log_identity("sam@example.org", &sam);
        let mut lying = server.proof("kim@example.org", sams, Some(listed), None);
        assert_eq!(
            lying.check(
                DOMAIN,
                "kim@example.org",
                &sam,
                Some(&list),
                &server.keys,
                None
            ),
            Err(LogProblem::NotLogged)
        );
        // A head another server signed, or nobody.
        lying = server.proof("kim@example.org", at, Some(listed), None);
        lying.head.signature = vec![0; 64];
        assert_eq!(
            lying.check(
                DOMAIN,
                "kim@example.org",
                &kim,
                Some(&list),
                &server.keys,
                None
            ),
            Err(LogProblem::BadHead)
        );
        assert_eq!(
            proof.check(
                "example.net",
                "kim@example.org",
                &kim,
                Some(&list),
                &server.keys,
                None
            ),
            Err(LogProblem::BadHead)
        );
        // No first entry for a log not seen before.
        let mut startless = server.proof("kim@example.org", at, Some(listed), None);
        startless.start = None;
        assert_eq!(
            startless.check(
                DOMAIN,
                "kim@example.org",
                &kim,
                Some(&list),
                &server.keys,
                None
            ),
            Err(LogProblem::NoStart)
        );

        // Later, from what the device kept: the log grew.
        let newer = device_list(2);
        let relisted = server.log_list("kim@example.org", &newer, 2);
        let proof = server.proof("kim@example.org", at, Some(relisted), Some(known.head.size));
        let kept = proof
            .check(
                DOMAIN,
                "kim@example.org",
                &kim,
                Some(&newer),
                &server.keys,
                Some(&known),
            )
            .unwrap();
        assert_eq!(kept.head.size, 5);

        // A log that went back: rebuilt without Sam.
        let mut rebuilt = Server::new();
        rebuilt.tagger = Tagger::from_bytes(server.tagger.to_bytes().as_slice()).unwrap();
        rebuilt.log = Log::new();
        rebuilt.log.push(server.log.entries(0, 1).remove(0));
        let at = rebuilt.log_identity("kim@example.org", &kim);
        rebuilt.log_list("kim@example.org", &list, 1);
        let relisted = rebuilt.log_list("kim@example.org", &newer, 2);
        let mut other = rebuilt.proof("kim@example.org", at, Some(relisted), Some(0));
        other.consistency = Vec::new();
        assert_eq!(
            other.check(
                DOMAIN,
                "kim@example.org",
                &kim,
                Some(&newer),
                &server.keys,
                Some(&kept)
            ),
            Err(LogProblem::WentBack)
        );
    }

    #[test]
    fn entries_must_be_well_formed() {
        assert!(Entry::from_bytes(b"{}").is_none());
        let short = Entry::Identity {
            tag: vec![1; 31],
            identity: vec![2; 32],
            at: 0,
        };
        assert!(Entry::from_bytes(&short.to_bytes()).is_none());
        let good = Entry::Devices {
            tag: vec![1; 32],
            version: 4,
            list: vec![2; 32],
            at: 9,
        };
        assert_eq!(Entry::from_bytes(&good.to_bytes()), Some(good.clone()));
        assert_eq!(good.tag(), Some(&[1u8; 32][..]));
        assert!(Entry::from_bytes(&vec![b' '; MAX_ENTRY + 1]).is_none());
    }
}
