use bdk_sp::{encoding::SilentPaymentCode, receive::scan::Scanner, send::psbt::derive_sp};
use bitcoin::{
    absolute::LockTime,
    hashes::Hash,
    key::Secp256k1,
    psbt,
    secp256k1::{All, SecretKey},
    transaction::Version,
    Amount, Network, OutPoint, PrivateKey, Psbt, PublicKey, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, Witness,
};
use miniscript::psbt::PsbtExt;
use std::collections::BTreeMap;

/// Returns the script pubkey locked to a public key, and its redeem script if there is one.
type InputScript = fn(&PublicKey) -> (ScriptBuf, Option<ScriptBuf>);

fn secret_key(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).expect("valid secret key")
}

fn p2wpkh(pubkey: &PublicKey) -> (ScriptBuf, Option<ScriptBuf>) {
    let wpubkey_hash = pubkey.wpubkey_hash().expect("compressed key");
    (ScriptBuf::new_p2wpkh(&wpubkey_hash), None)
}

fn p2sh_p2wpkh(pubkey: &PublicKey) -> (ScriptBuf, Option<ScriptBuf>) {
    let (redeem_script, _) = p2wpkh(pubkey);
    let script_pubkey = ScriptBuf::new_p2sh(&redeem_script.script_hash());
    (script_pubkey, Some(redeem_script))
}

/// Pays a silent payment code from one input per element of `input_scripts`, and returns how many
/// outputs the recipient finds in the resulting transaction.
fn count_outputs_found_by_receiver(input_scripts: &[InputScript]) -> usize {
    let secp = Secp256k1::<All>::new();
    let scan_sk = secret_key(0x11);
    let spend_pk = secret_key(0x22).public_key(&secp);
    let recipient =
        SilentPaymentCode::new_v0(scan_sk.public_key(&secp), spend_pk, Network::Regtest);

    let mut keys = BTreeMap::new();
    let mut prevouts = vec![];
    let mut txins = vec![];
    let mut psbt_inputs = vec![];
    for (byte, input_script) in (1u8..).zip(input_scripts) {
        let privkey = PrivateKey::new(secret_key(byte), Network::Regtest);
        let pubkey = privkey.public_key(&secp);
        keys.insert(pubkey, privkey);

        let (script_pubkey, redeem_script) = input_script(&pubkey);
        let prevout = TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey,
        };
        prevouts.push(prevout.clone());
        txins.push(TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([byte; 32]), 0),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        });
        psbt_inputs.push(psbt::Input {
            witness_utxo: Some(prevout),
            redeem_script,
            bip32_derivation: [(pubkey.inner, Default::default())].into(),
            ..Default::default()
        });
    }

    let mut psbt = Psbt::from_unsigned_tx(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: txins,
        output: vec![TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: recipient.get_placeholder_p2tr_spk(),
        }],
    })
    .expect("unsigned transaction");
    psbt.inputs = psbt_inputs;

    // Finalizing strips the key origins, but `derive_sp` needs them to look up the private keys.
    let origins = psbt
        .inputs
        .iter()
        .map(|input| input.bip32_derivation.clone())
        .collect::<Vec<_>>();
    psbt.sign(&keys, &secp).expect("should sign all inputs");
    psbt.finalize_mut(&secp)
        .expect("should finalize all inputs");
    for (input, origin) in psbt.inputs.iter_mut().zip(origins) {
        input.bip32_derivation = origin;
    }

    derive_sp(&mut psbt, &keys, &[recipient], &secp).expect("should derive outputs");

    // The signatures no longer commit to the final outputs, but scanning doesn't verify them.
    let tx = psbt.extract_tx_unchecked_fee_rate();
    Scanner::new(scan_sk, spend_pk, BTreeMap::new())
        .scan_tx(&tx, &prevouts)
        .expect("should scan transaction")
        .len()
}

#[test]
fn receiver_finds_output_paid_from_p2wpkh_inputs() {
    assert_eq!(count_outputs_found_by_receiver(&[p2wpkh, p2wpkh]), 1);
}

#[test]
fn receiver_finds_output_paid_from_p2wpkh_and_p2sh_p2wpkh_inputs() {
    assert_eq!(count_outputs_found_by_receiver(&[p2wpkh, p2sh_p2wpkh]), 1);
}

#[test]
fn receiver_finds_output_paid_from_only_p2sh_p2wpkh_input() {
    assert_eq!(count_outputs_found_by_receiver(&[p2sh_p2wpkh]), 1);
}
