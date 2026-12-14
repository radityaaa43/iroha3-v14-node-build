//! Native CBDC confidential (v2) helper built on `iroha_core::zk::confidential_v2`.
//!
//! Stateless: the caller keeps wallet state (notes, ordered tree commitments).
//! The CLI has `app zk shield/unshield` but no `ZkTransfer` command and no prover,
//! so this helper derives notes, builds proofs, and submits `ZkTransfer`.
//!
//! Subcommands (hex = 64 hex chars, JSON on stdout):
//!   new-asset-id
//!   keygen
//!   note <asset> <amount> <rho-hex> <owner-tag-hex>
//!   root <tree.json>
//!   vk-commitment
//!   prove-transfer <request.json> <out.json>
//!   prove-unshield <request.json> <out.json>     (out.json is valid for `app zk unshield --proof-json`)
//!   tamper-proof <in.json> <out.json>          (test only: flip one transcript byte, re-encode envelope)
//!   seal-memo <memo-pub-hex> <asset> <commitment-hex> <amount> <rho-hex>
//!   open-memos <memo-seed-hex> <owner-tag-hex> <asset> <memos.json>
//!   submit-transfer <client.toml> <out.json> [metadata.json]
//!   register-asset <client.toml> <new-asset-definition.json>
//!       Register one asset definition from a full NewAssetDefinition JSON (incl. metadata).
//!   submit-dvp <client.toml> <metadata.json> <leg1-out.json> <leg2-out.json> [...]
//!       Confidential DvP: one transaction with one ZkTransfer per leg (e.g. RD leg proved by the
//!       buyer, DFABI leg proved by the seller). Atomic: all legs commit or none do.
//!   gas-transfer <out.json>
//!       Print the gas `iroha_core::gas::meter_instruction` charges for that ZkTransfer.
//!   shield-batch <client.toml> <asset> <from-account> <amount> <commitments.json> <per-tx>
//!       Load-test setup: shield `amount` into each listed note commitment (JSON hex array),
//!       `per-tx` Shield instructions per transaction, in order, each tx waited for.
//!       The encrypted payload is a fixed placeholder; recipients get notes out of band.
//!   decode-instruction <base64>                 (Debug-print one Norito InstructionBox, as any node can)
//!   nullifier <chain> <asset> <spend-key-hex> <rho-hex>
//!       Print {"nullifier": hex}: the nullifier a note with that rho spends under (chain, asset, spend key).
//!
//! Stdin mode: `keygen`, `new-asset-id`, `note`, `prove-transfer`, `seal-memo`, `open-memos` and `nullifier`
//! called with no positional argument read one JSON object from stdin and print one JSON value on stdout
//! (`keygen` and `new-asset-id` read nothing). Input fields: `note` {asset, amount, rho, owner_tag};
//! `prove-transfer` the request.json object, prints the full out.json object and writes no file;
//! `seal-memo` {memo_pub, asset, commitment, amount, rho}; `open-memos` {memo_seed, owner_tag, asset, memos: [..]};
//! `nullifier` {chain, asset, spend_key, rho}.
//!
//! Note memos: the recipient learns (amount, rho) of a new note from a memo attached to the
//! transaction metadata. Memo = X25519 (ephemeral-static, `iroha_crypto::kex::X25519Sha256`) +
//! ChaCha20-Poly1305 (`iroha_crypto::encryption`), AAD binds asset + commitment, fixed-size
//! plaintext (u64 amount LE || rho). Memos carry no recipient identifier: wallets trial-decrypt.
//!
//! request.json: {"chain", "asset", "spend_key", "tree": [hex], "inputs": [{"amount","rho","diversifier","leaf_index"}],
//!                "outputs": [{"amount","rho","owner_tag"}]  (transfer)  | "public_amount": n  (unshield)}

use std::{env, fs, io::Read, path::Path};

use base64::Engine as _;
use eyre::{Result, ensure, eyre};
use iroha::{
    client::Client,
    config::{Config, LoadPath},
    data_model::{
        ChainId,
        asset::AssetDefinitionId,
        isi::zk::ZkTransfer,
        proof::{ProofAttachment, ProofBox, VerifyingKeyBox, VerifyingKeyId},
    },
};
use iroha_core::zk::confidential_v2 as cv2;
use iroha_crypto::{
    KeyGenOption,
    encryption::{ChaCha20Poly1305, SymmetricEncryptor},
    kex::{KeyExchangeScheme, X25519Sha256},
};
use norito::json::Value;

const BACKEND: &str = "halo2/ipa";
// Versions registered by Kagami localnet genesis.
const VK_TRANSFER: (&str, u32) = ("vk_transfer", 1);
const VK_UNSHIELD: (&str, u32) = ("vk_unshield", 2);

fn h32(value: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(value.trim().trim_start_matches("0x"))?;
    bytes.try_into().map_err(|_| eyre!("expected 32-byte hex"))
}

fn random32() -> Result<[u8; 32]> {
    let mut buf = [0u8; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf)
}

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value> {
    v.get(key).ok_or_else(|| eyre!("missing field `{key}`"))
}

fn str_of<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    field(v, key)?.as_str().ok_or_else(|| eyre!("`{key}` must be a string"))
}

fn u64_of(v: &Value, key: &str) -> Result<u64> {
    field(v, key)?.as_u64().ok_or_else(|| eyre!("`{key}` must be an unsigned integer"))
}

fn array_of<'a>(v: &'a Value, key: &str) -> Result<&'a Vec<Value>> {
    field(v, key)?.as_array().ok_or_else(|| eyre!("`{key}` must be an array"))
}

fn read_json(path: &str) -> Result<Value> {
    Ok(norito::json::from_str(&fs::read_to_string(path)?)?)
}

fn stdin_json() -> Result<Value> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input)?;
    Ok(norito::json::from_str(&input)?)
}

fn write_json(path: &str, value: &Value) -> Result<()> {
    ensure!(!Path::new(path).exists(), "output already exists; refusing to overwrite");
    fs::write(path, norito::json::to_json_pretty(value)?)?;
    Ok(())
}

fn hex_list(items: &[[u8; 32]]) -> Value {
    Value::Array(items.iter().map(|x| Value::from(hex::encode(x))).collect())
}

fn vk(name_version: (&str, u32), unshield: bool) -> Result<(VerifyingKeyBox, String, [u8; 32])> {
    let record = if unshield {
        cv2::confidential_unshield_v2_vk_record(name_version.0, name_version.1)
    } else {
        cv2::confidential_transfer_v2_vk_record(name_version.0, name_version.1)
    }
    .map_err(|e| eyre!(e))?;
    let key = record.key.clone().ok_or_else(|| eyre!("verifying key has no inline bytes"))?;
    Ok((key, record.circuit_id, record.commitment))
}

struct Request {
    chain: ChainId,
    asset: String,
    spend_key: [u8; 32],
    tree: Vec<[u8; 32]>,
    root: [u8; 32],
    inputs: Vec<(u64, [u8; 32], [u8; 32], usize)>,
}

fn parse_request(v: &Value) -> Result<Request> {
    let asset = str_of(v, "asset")?.to_owned();
    // Reject a non-canonical asset literal: the asset tag is derived from this exact string.
    let parsed: AssetDefinitionId = asset.parse().map_err(|e| eyre!("invalid asset: {e:?}"))?;
    ensure!(parsed.to_string() == asset, "asset id is not canonical");
    let spend_key = h32(str_of(v, "spend_key")?)?;
    // "tree" is the commitment list, or a path to a JSON file holding it (large trees).
    let tree_file = match v.get("tree") {
        Some(Value::String(path)) => Some(read_json(path)?),
        _ => None,
    };
    let tree = tree_file.as_ref().map_or_else(|| array_of(v, "tree"), |t| {
        t.as_array().ok_or_else(|| eyre!("tree file must be a JSON array"))
    })?
        .iter()
        .map(|x| h32(x.as_str().ok_or_else(|| eyre!("tree entries must be hex"))?))
        .collect::<Result<Vec<_>>>()?;
    let root = cv2::compute_confidential_root_v2(&tree).map_err(|e| eyre!(e))?;
    let mut inputs = Vec::new();
    for input in array_of(v, "inputs")? {
        let amount = u64_of(input, "amount")?;
        let rho = h32(str_of(input, "rho")?)?;
        let diversifier = h32(str_of(input, "diversifier")?)?;
        let leaf = usize::try_from(u64_of(input, "leaf_index")?)?;
        // Fail early with a clear message if the note is not ours or not at that leaf.
        let owner = cv2::derive_confidential_owner_tag_v2_with_diversifier(&spend_key, diversifier)
            .map_err(|e| eyre!(e))?;
        let commitment = cv2::derive_confidential_note_v2(&asset, u128::from(amount), rho, owner)
            .map_err(|e| eyre!(e))?;
        ensure!(tree.get(leaf) == Some(&commitment), "input note does not match tree leaf {leaf} for this spend key");
        inputs.push((amount, rho, diversifier, leaf));
    }
    Ok(Request { chain: ChainId::from(str_of(v, "chain")?), asset, spend_key, tree, root, inputs })
}

const MEMO_AAD: &[u8] = b"cbdc-note-memo-v1";

fn memo_aad(asset: &str, commitment: &[u8; 32]) -> Vec<u8> {
    [MEMO_AAD, asset.as_bytes(), commitment].concat()
}

/// Encrypt (amount, rho) of a note to the recipient's static X25519 memo key.
fn seal_memo(recipient_pub: &[u8], asset: &str, commitment: [u8; 32], amount: u64, rho: [u8; 32]) -> Result<Value> {
    let kex = X25519Sha256::new();
    let recipient = X25519Sha256::decode_public_key(recipient_pub).map_err(|e| eyre!("memo pub: {e:?}"))?;
    let (epk, esk) = kex.keypair(KeyGenOption::UseSeed(random32()?.to_vec()));
    let shared = kex.compute_shared_secret(&esk, &recipient).map_err(|e| eyre!("ecdh: {e:?}"))?;
    let enc = SymmetricEncryptor::<ChaCha20Poly1305>::new_from_session_key(&shared).map_err(|e| eyre!("{e:?}"))?;
    let plaintext = [amount.to_le_bytes().as_slice(), rho.as_slice()].concat();
    let ct = enc.encrypt_easy(memo_aad(asset, &commitment), plaintext).map_err(|e| eyre!("{e:?}"))?;
    Ok(Value::Object([
        ("c".to_owned(), Value::from(hex::encode(commitment))),
        ("epk".to_owned(), Value::from(hex::encode(X25519Sha256::encode_public_key(&epk)))),
        ("ct".to_owned(), Value::from(base64::engine::general_purpose::STANDARD.encode(ct))),
    ].into_iter().collect()))
}

/// Trial-decrypt memos; keep only notes that decrypt AND re-derive to the memo's commitment
/// under our owner tag (so a forged memo cannot plant a fake note).
fn open_memos(memo_seed: &[u8], owner_tag: [u8; 32], asset: &str, memos: &[Value]) -> Result<Vec<Value>> {
    let kex = X25519Sha256::new();
    let (_, sk) = kex.keypair(KeyGenOption::UseSeed(memo_seed.to_vec()));
    let mut found = Vec::new();
    for memo in memos {
        let (Ok(c), Ok(epk), Ok(ct)) = (str_of(memo, "c"), str_of(memo, "epk"), str_of(memo, "ct")) else { continue };
        let (Ok(commitment), Ok(epk_bytes), Ok(ct)) =
            (h32(c), hex::decode(epk), base64::engine::general_purpose::STANDARD.decode(ct)) else { continue };
        let Ok(epk) = X25519Sha256::decode_public_key(&epk_bytes) else { continue };
        let Ok(shared) = kex.compute_shared_secret(&sk, &epk) else { continue };
        let Ok(enc) = SymmetricEncryptor::<ChaCha20Poly1305>::new_from_session_key(&shared) else { continue };
        let Ok(pt) = enc.decrypt_easy(memo_aad(asset, &commitment), ct) else { continue };
        if pt.len() != 40 { continue; }
        let amount = u64::from_le_bytes(pt[..8].try_into()?);
        let rho: [u8; 32] = pt[8..].try_into()?;
        let derived = cv2::derive_confidential_note_v2(asset, amount.into(), rho, owner_tag).map_err(|e| eyre!(e))?;
        if derived != commitment { continue; }
        found.push(Value::Object([
            ("commitment".to_owned(), Value::from(hex::encode(commitment))),
            ("amount".to_owned(), Value::from(amount)),
            ("rho".to_owned(), Value::from(hex::encode(rho))),
        ].into_iter().collect()));
    }
    Ok(found)
}

fn proof_json(proof: &ProofBox, vk_name: &str, commitment: [u8; 32]) -> Vec<(String, Value)> {
    vec![
        ("backend".into(), Value::from(BACKEND)),
        ("proof_b64".into(), Value::from(base64::engine::general_purpose::STANDARD.encode(&proof.bytes))),
        ("vk_ref".into(), Value::Object([("backend".to_owned(), Value::from(BACKEND)),
                                          ("name".to_owned(), Value::from(vk_name))].into_iter().collect())),
        ("vk_commitment_hex".into(), Value::from(hex::encode(commitment))),
    ]
}

/// Build the `ZkTransfer` described by a `prove-transfer` output file.
fn zk_transfer(v: &Value) -> Result<ZkTransfer> {
    let bytes = base64::engine::general_purpose::STANDARD.decode(str_of(v, "proof_b64")?)?;
    let mut att = ProofAttachment::new_ref(BACKEND.into(), ProofBox::new(BACKEND.into(), bytes),
        VerifyingKeyId::new(BACKEND, VK_TRANSFER.0));
    att.vk_commitment = Some(h32(str_of(v, "vk_commitment_hex")?)?);
    let list = |key: &str| -> Result<Vec<[u8; 32]>> {
        array_of(v, key)?.iter().map(|x| h32(x.as_str().unwrap_or_default())).collect()
    };
    let asset: AssetDefinitionId = str_of(v, "asset")?.parse().map_err(|e| eyre!("{e:?}"))?;
    Ok(ZkTransfer::new(asset, list("nullifiers")?, list("outputs")?, att, Some(h32(str_of(v, "root")?)?)))
}

fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let arg = |i: usize| args.get(i).map(String::as_str).ok_or_else(|| eyre!("missing argument {i}; see file header"));
    match arg(0)? {
        "new-asset-id" => {
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&random32()?[..16]);
            bytes[6] = (bytes[6] & 0x0f) | 0x40; // UUIDv4 version
            bytes[8] = (bytes[8] & 0x3f) | 0x80; // RFC4122 variant
            let id = AssetDefinitionId::from_uuid_bytes(bytes).map_err(|e| eyre!("{e:?}"))?;
            println!("{}", norito::json::to_json(&Value::from(id.to_string()))?);
        }
        "keygen" => {
            let spend_key = random32()?;
            let diversifier = cv2::derive_confidential_diversifier_v2(&random32()?);
            let owner_tag = cv2::derive_confidential_owner_tag_v2_with_diversifier(&spend_key, diversifier)
                .map_err(|e| eyre!(e))?;
            let memo_seed = random32()?;
            let (memo_pub, _) = X25519Sha256::new().keypair(KeyGenOption::UseSeed(memo_seed.to_vec()));
            let out: Value = Value::Object([
                ("spend_key".to_owned(), Value::from(hex::encode(spend_key))),
                ("diversifier".to_owned(), Value::from(hex::encode(diversifier))),
                ("owner_tag".to_owned(), Value::from(hex::encode(owner_tag))),
                ("memo_seed".to_owned(), Value::from(hex::encode(memo_seed))),
                ("memo_pub".to_owned(), Value::from(hex::encode(X25519Sha256::encode_public_key(&memo_pub)))),
            ].into_iter().collect());
            println!("{}", norito::json::to_json(&out)?);
        }
        "note" => {
            let (asset, amount, rho, owner_tag): (String, u128, [u8; 32], [u8; 32]) = if args.len() == 1 {
                let v = stdin_json()?;
                (str_of(&v, "asset")?.to_owned(), u128::from(u64_of(&v, "amount")?), h32(str_of(&v, "rho")?)?, h32(str_of(&v, "owner_tag")?)?)
            } else {
                (arg(1)?.to_owned(), arg(2)?.parse()?, h32(arg(3)?)?, h32(arg(4)?)?)
            };
            let c = cv2::derive_confidential_note_v2(&asset, amount, rho, owner_tag)
                .map_err(|e| eyre!(e))?;
            println!("{}", norito::json::to_json(&Value::from(hex::encode(c)))?);
        }
        "root" => {
            let v = read_json(arg(1)?)?;
            let tree = v.as_array().ok_or_else(|| eyre!("tree must be an array"))?
                .iter().map(|x| h32(x.as_str().unwrap_or_default())).collect::<Result<Vec<_>>>()?;
            let root = cv2::compute_confidential_root_v2(&tree).map_err(|e| eyre!(e))?;
            println!("{}", norito::json::to_json(&Value::from(hex::encode(root)))?);
        }
        "vk-commitment" => {
            let (_, tc, t) = vk(VK_TRANSFER, false)?;
            let (_, uc, u) = vk(VK_UNSHIELD, true)?;
            let out: Value = Value::Object([
                ("vk_transfer".to_owned(), Value::from(hex::encode(t))),
                ("vk_transfer_circuit".to_owned(), Value::from(tc)),
                ("vk_unshield".to_owned(), Value::from(hex::encode(u))),
                ("vk_unshield_circuit".to_owned(), Value::from(uc)),
            ].into_iter().collect());
            println!("{}", norito::json::to_json(&out)?);
        }
        "prove-transfer" => {
            let v = if args.len() == 1 { stdin_json()? } else { read_json(arg(1)?)? };
            let r = parse_request(&v)?;
            let mut outputs = Vec::new();
            for o in array_of(&v, "outputs")? {
                outputs.push(cv2::ConfidentialTransferOutputV2 {
                    amount: u128::from(u64_of(o, "amount")?),
                    rho: h32(str_of(o, "rho")?)?,
                    owner_tag: h32(str_of(o, "owner_tag")?)?,
                });
            }
            let ins_total: u64 = r.inputs.iter().map(|i| i.0).sum();
            let outs_total: u128 = outputs.iter().map(|o| o.amount).sum();
            ensure!(u128::from(ins_total) == outs_total, "inputs and outputs must balance");
            let inputs: Vec<_> = r.inputs.iter().map(|&(amount, rho, diversifier, leaf_index)| {
                cv2::ConfidentialTransferInputV2 { amount: amount.into(), rho, diversifier, leaf_index }
            }).collect();
            let (vk_box, circuit, commitment) = vk(VK_TRANSFER, false)?;
            let p = cv2::build_confidential_transfer_proof_v2(&r.chain, &r.asset, &r.spend_key, &r.tree,
                &inputs, &outputs, r.root, &circuit, &vk_box).map_err(|e| eyre!(e))?;
            ensure!(p.root == r.root, "prover root differs from local tree root");
            let mut fields = proof_json(&p.proof, VK_TRANSFER.0, commitment);
            fields.extend([
                ("asset".into(), Value::from(r.asset.clone())),
                ("nullifiers".into(), hex_list(&p.nullifiers)),
                ("outputs".into(), hex_list(&p.output_commitments)),
                ("root".into(), Value::from(hex::encode(p.root))),
            ]);
            let out = Value::Object(fields.into_iter().collect());
            if args.len() == 1 {
                println!("{}", norito::json::to_json(&out)?);
            } else {
                write_json(arg(2)?, &out)?;
                println!("{}", norito::json::to_json(&Value::Object([
                    ("nullifiers".to_owned(), hex_list(&p.nullifiers)),
                    ("outputs".to_owned(), hex_list(&p.output_commitments)),
                    ("root".to_owned(), Value::from(hex::encode(p.root))),
                ].into_iter().collect()))?);
            }
        }
        "prove-unshield" => {
            let v = read_json(arg(1)?)?;
            let r = parse_request(&v)?;
            let public_amount = u64_of(&v, "public_amount")?;
            ensure!(r.inputs.iter().map(|i| i.0).sum::<u64>() == public_amount,
                    "unshield v2 has no change output: public_amount must equal the input notes");
            let inputs: Vec<_> = r.inputs.iter().map(|&(amount, rho, diversifier, leaf_index)| {
                cv2::ConfidentialUnshieldInputV2 { amount: amount.into(), rho, diversifier, leaf_index }
            }).collect();
            let (vk_box, circuit, commitment) = vk(VK_UNSHIELD, true)?;
            let p = cv2::build_confidential_unshield_proof_v2(&r.chain, &r.asset, &r.spend_key, &r.tree,
                &inputs, public_amount.into(), r.root, &circuit, &vk_box).map_err(|e| eyre!(e))?;
            ensure!(p.root == r.root, "prover root differs from local tree root");
            let mut fields = proof_json(&p.proof, VK_UNSHIELD.0, commitment);
            fields.extend([
                ("nullifiers".into(), hex_list(&p.nullifiers)),
                ("root".into(), Value::from(hex::encode(p.root))),
            ]);
            write_json(arg(2)?, &Value::Object(fields.into_iter().collect()))?;
            println!("{}", norito::json::to_json(&Value::Object([
                ("nullifiers".to_owned(), hex_list(&p.nullifiers)),
                ("root".to_owned(), Value::from(hex::encode(p.root))),
            ].into_iter().collect()))?);
        }
        "tamper-proof" => {
            // Test helper: flip one byte inside the halo2 transcript (ZK1 `PROF` TLV) and
            // re-encode the Norito envelope, so the node reaches real proof verification
            // instead of failing envelope decoding (Norito checksum) or public-input parsing.
            let mut v = read_json(arg(1)?)?;
            let bytes = base64::engine::general_purpose::STANDARD.decode(str_of(&v, "proof_b64")?)?;
            let mut envelope: iroha::data_model::zk::OpenVerifyEnvelope = norito::decode_from_bytes(&bytes)
                .map_err(|e| eyre!("envelope decode: {e:?}"))?;
            let pb = &mut envelope.proof_bytes;
            ensure!(pb.len() > 12 && &pb[..4] == b"ZK1\0" && &pb[4..8] == b"PROF", "unexpected ZK1 layout");
            let len = u32::from_le_bytes(pb[8..12].try_into()?) as usize;
            ensure!(len > 0 && 12 + len <= pb.len(), "bad PROF length");
            pb[12 + len / 2] ^= 0x01;
            let tampered = norito::to_bytes(&envelope).map_err(|e| eyre!("envelope encode: {e:?}"))?;
            if let Value::Object(map) = &mut v {
                map.insert("proof_b64".into(), Value::from(base64::engine::general_purpose::STANDARD.encode(tampered)));
            }
            write_json(arg(2)?, &v)?;
            println!("{}", norito::json::to_json(&Value::from(format!("flipped transcript byte {} of {len}", len / 2)))?);
        }
        "seal-memo" => {
            let memo = if args.len() == 1 {
                let v = stdin_json()?;
                seal_memo(&hex::decode(str_of(&v, "memo_pub")?)?, str_of(&v, "asset")?, h32(str_of(&v, "commitment")?)?, u64_of(&v, "amount")?, h32(str_of(&v, "rho")?)?)?
            } else {
                seal_memo(&hex::decode(arg(1)?)?, arg(2)?, h32(arg(3)?)?, arg(4)?.parse()?, h32(arg(5)?)?)?
            };
            println!("{}", norito::json::to_json(&memo)?);
        }
        "open-memos" => {
            let found = if args.len() == 1 {
                let v = stdin_json()?;
                open_memos(&h32(str_of(&v, "memo_seed")?)?, h32(str_of(&v, "owner_tag")?)?, str_of(&v, "asset")?, array_of(&v, "memos")?)?
            } else {
                let memos = read_json(arg(4)?)?;
                let list = memos.as_array().ok_or_else(|| eyre!("memos must be an array"))?;
                open_memos(&h32(arg(1)?)?, h32(arg(2)?)?, arg(3)?, list)?
            };
            println!("{}", norito::json::to_json(&Value::Array(found))?);
        }
        "nullifier" => {
            let (chain, asset, spend_key, rho): (String, String, [u8; 32], [u8; 32]) = if args.len() == 1 {
                let v = stdin_json()?;
                (str_of(&v, "chain")?.to_owned(), str_of(&v, "asset")?.to_owned(), h32(str_of(&v, "spend_key")?)?, h32(str_of(&v, "rho")?)?)
            } else {
                (arg(1)?.to_owned(), arg(2)?.to_owned(), h32(arg(3)?)?, h32(arg(4)?)?)
            };
            // Same canonical-asset check as parse_request: the asset tag is derived from this exact string.
            let parsed: AssetDefinitionId = asset.parse().map_err(|e| eyre!("invalid asset: {e:?}"))?;
            ensure!(parsed.to_string() == asset, "asset id is not canonical");
            let n = cv2::derive_confidential_nullifier_v2(&chain, &asset, &spend_key, rho);
            println!("{}", norito::json::to_json(&Value::Object([
                ("nullifier".to_owned(), Value::from(hex::encode(n))),
            ].into_iter().collect()))?);
        }
        "decode-instruction" => {
            let bytes = base64::engine::general_purpose::STANDARD.decode(arg(1)?.trim())?;
            let isi: iroha::data_model::isi::InstructionBox =
                norito::decode_from_bytes(&bytes).map_err(|e| eyre!("instruction decode: {e:?}"))?;
            let any = isi.as_any();
            use iroha::data_model::isi::{TransferBox, zk::{Shield, Unshield}};
            if let Some(x) = any.downcast_ref::<ZkTransfer>() { println!("{x:?}") }
            else if let Some(x) = any.downcast_ref::<Shield>() { println!("{x:?}") }
            else if let Some(x) = any.downcast_ref::<Unshield>() { println!("{x:?}") }
            else if let Some(x) = any.downcast_ref::<TransferBox>() { println!("{x:?}") }
            else { println!("{isi:?}") }
        }
        "gas-transfer" => {
            let v = read_json(arg(1)?)?;
            let isi = zk_transfer(&v)?;
            let gas = iroha_core::gas::meter_instruction(&iroha::data_model::isi::InstructionBox::from(isi));
            println!("{}", norito::json::to_json(&Value::from(gas))?);
        }
        "shield-batch" => {
            use iroha::data_model::{account::AccountId, confidential::ConfidentialEncryptedPayload, isi::zk::Shield};
            let config = Config::load(LoadPath::Explicit(arg(1)?)).map_err(|e| eyre!("{e:?}"))?;
            let asset: AssetDefinitionId = arg(2)?.parse().map_err(|e| eyre!("{e:?}"))?;
            let from = AccountId::parse_encoded(arg(3)?).map(|p| p.into_account_id()).map_err(|e| eyre!("{e:?}"))?;
            let amount: u128 = arg(4)?.parse()?;
            let list = read_json(arg(5)?)?;
            let commitments: Vec<[u8; 32]> = list.as_array().ok_or_else(|| eyre!("commitments must be an array"))?
                .iter().map(|x| h32(x.as_str().unwrap_or_default())).collect::<Result<_>>()?;
            let per_tx: usize = arg(6)?.parse()?;
            ensure!(per_tx > 0, "per-tx must be > 0");
            let client = Client::new(config);
            for chunk in commitments.chunks(per_tx) {
                let isis: Vec<Shield> = chunk.iter().map(|c| Shield::new(asset.clone(), from.clone(), amount, *c,
                    ConfidentialEncryptedPayload::new([0x22; 32], [0x33; 24], vec![0; 48]))).collect();
                client.submit_all_blocking(isis)?;
            }
            println!("{}", norito::json::to_json(&Value::from(commitments.len() as u64))?);
        }
        "submit-transfer" => {
            let config = Config::load(LoadPath::Explicit(arg(1)?)).map_err(|e| eyre!("{e:?}"))?;
            let v = read_json(arg(2)?)?;
            let isi = zk_transfer(&v)?;
            let client = Client::new(config);
            let hash = match args.get(3) {
                Some(path) => {
                    let metadata: iroha::data_model::metadata::Metadata =
                        norito::json::from_str(&fs::read_to_string(path)?)?;
                    client.submit_blocking_with_metadata(isi, metadata)?
                }
                None => client.submit_blocking(isi)?,
            };
            println!("{}", norito::json::to_json(&Value::from(hash.to_string()))?);
        }
        "register-asset" => {
            // The CLI register command cannot attach metadata or a balance scope policy;
            // the full NewAssetDefinition comes from JSON (same schema as genesis).
            let config = Config::load(LoadPath::Explicit(arg(1)?)).map_err(|e| eyre!("{e:?}"))?;
            let definition: iroha::data_model::asset::NewAssetDefinition =
                norito::json::from_str(&fs::read_to_string(arg(2)?)?)?;
            let isi = iroha::data_model::isi::Register::asset_definition(definition);
            let hash = Client::new(config).submit_blocking(isi)?;
            println!("{}", norito::json::to_json(&Value::from(hash.to_string()))?);
        }
        "submit-dvp" => {
            // Confidential DvP: every leg is a ZkTransfer authorized by its owner's proof
            // (spend key), all in ONE transaction, so either every leg commits or none does.
            let config = Config::load(LoadPath::Explicit(arg(1)?)).map_err(|e| eyre!("{e:?}"))?;
            let metadata: iroha::data_model::metadata::Metadata =
                norito::json::from_str(&fs::read_to_string(arg(2)?)?)?;
            ensure!(args.len() >= 5, "submit-dvp needs at least two legs");
            let legs: Vec<ZkTransfer> = args[3..].iter().map(|path| zk_transfer(&read_json(path)?)).collect::<Result<_>>()?;
            let hash = Client::new(config).submit_all_blocking_with_metadata(legs, metadata)?;
            println!("{}", norito::json::to_json(&Value::from(hash.to_string()))?);
        }
        other => return Err(eyre!("unknown subcommand `{other}`; see file header")),
    }
    Ok(())
}
