use super::*;

#[test]
#[parallel]
fn success() {
    initialize();

    let amount: u64 = 66;
    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();
    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party.send(recipient_map, FEE_RATE, None).txid;

    let consignment_path = party
        .wallet
        .get_send_consignment_path(&asset.asset_id, &txid);
    let consignment = RgbTransfer::load_file(consignment_path).unwrap();
    let message = b"test nonce";
    let signatures = party
        .wallet
        .prove_asset_ownership(&consignment, message)
        .unwrap();
    assert!(!signatures.is_empty());

    let secp = Secp256k1::new();
    let bundle = consignment.bundled_witnesses().last().unwrap();
    let tx = &bundle.tx;
    for sig in &signatures {
        let mut preimage = Vec::new();
        preimage.extend_from_slice(sig.outpoint.txid.as_bytes());
        preimage.extend_from_slice(b":");
        preimage.extend_from_slice(sig.outpoint.vout.to_string().as_bytes());
        preimage.extend_from_slice(b":");
        preimage.extend_from_slice(message);
        let expected_hash: sha256::Hash = Sha256Hash::hash(&preimage);
        assert_eq!(sig.message, expected_hash.to_byte_array());

        // Verify signatures
        let xonly = XOnlyPublicKey::from_slice(&sig.pubkey).unwrap();
        let schnorr_sig =
            bdk_wallet::bitcoin::secp256k1::schnorr::Signature::from_slice(&sig.signature).unwrap();
        let msg =
            bdk_wallet::bitcoin::secp256k1::Message::from_digest(expected_hash.to_byte_array());
        secp.verify_schnorr(&schnorr_sig, &msg, &xonly).unwrap();

        if sig.outpoint.txid == txid {
            // verify pubkey matches witness TX P2TR output
            let output = tx.output.get(sig.outpoint.vout as usize).unwrap();
            let spk = output.script_pubkey.as_bytes();
            assert_eq!(spk.len(), 34);
            assert_eq!(spk[0], 0x51);
            assert_eq!(spk[1], 0x20);
            assert_eq!(&spk[2..34], sig.pubkey.as_slice());
        }
    }

    // the asset change is sealed to a pre-existing UTXO, not to a witness TX
    // output; its outpoint must be signed as well
    let transfers = party
        .wallet
        .list_transfers(AssetFilter::Id(asset.asset_id.clone()), TransferScope::All)
        .unwrap();
    let change_utxos = transfers
        .iter()
        .find(|t| t.txid.as_deref() == Some(&txid))
        .unwrap()
        .change_utxos
        .clone();
    assert!(!change_utxos.is_empty());
    for change_utxo in &change_utxos {
        assert!(
            signatures.iter().any(|sig| sig.outpoint == *change_utxo),
            "missing signature for change outpoint {change_utxo:?}"
        );
    }

    // settle the first transfer so change becomes spendable
    rcv_party.wait_for_refresh(None);
    party.wait_for_refresh(Some(&asset.asset_id));
    mine(false);
    rcv_party.wait_for_refresh(None);
    party.wait_for_refresh(Some(&asset.asset_id));

    // send to self with witness receive, both P2TR outputs should be ours
    let receive_data = party.witness_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: Some(WitnessData {
                amount_sat: 500,
                blinding: None,
            }),
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party.send(recipient_map, FEE_RATE, None).txid;
    let consignment_path = party
        .wallet
        .get_send_consignment_path(&asset.asset_id, &txid);
    let consignment = RgbTransfer::load_file(consignment_path).unwrap();
    let signatures = party
        .wallet
        .prove_asset_ownership(&consignment, b"self send")
        .unwrap();
    let witness_signatures = signatures
        .iter()
        .filter(|s| s.outpoint.txid == txid)
        .count();
    assert_eq!(witness_signatures, 2);
    let outpoints: HashSet<(String, u32)> = signatures
        .iter()
        .map(|s| (s.outpoint.txid.clone(), s.outpoint.vout))
        .collect();
    assert_eq!(outpoints.len(), signatures.len());
    let transfers = party
        .wallet
        .list_transfers(AssetFilter::Id(asset.asset_id.clone()), TransferScope::All)
        .unwrap();
    let change_utxos = transfers
        .iter()
        .find(|t| t.txid.as_deref() == Some(&txid))
        .unwrap()
        .change_utxos
        .clone();
    assert!(!change_utxos.is_empty());
    for change_utxo in &change_utxos {
        assert!(
            signatures.iter().any(|sig| sig.outpoint == *change_utxo),
            "missing signature for change outpoint {change_utxo:?}"
        );
    }
}

#[test]
#[parallel]
fn fail() {
    initialize();

    let amount: u64 = 66;
    let mut party = get_funded_party!();
    let mut rcv_party = get_funded_party!();
    let asset = party.issue_asset_nia(None);
    let receive_data = rcv_party.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party.send(recipient_map, FEE_RATE, None).txid;
    let consignment_path = party
        .wallet
        .get_send_consignment_path(&asset.asset_id, &txid);
    let consignment = RgbTransfer::load_file(consignment_path).unwrap();

    let (wo_wallet, _wo_online) = get_funded_noutxo_wallet(false, None);
    let result = wo_wallet.prove_asset_ownership(&consignment, b"test");
    assert!(matches!(result, Err(Error::WatchOnly)));

    let txn = party.wallet.database().begin_transaction().unwrap();
    let stock = party.wallet.rgb_stock(&txn).unwrap();
    let contract_id = ContractId::from_str(&asset.asset_id).unwrap();
    let (empty_consignment, _) = stock.transfer(contract_id, [], [], None, None).unwrap();
    let result = party
        .wallet
        .prove_asset_ownership(&empty_consignment, b"test");
    assert!(matches!(result, Err(Error::NoConsignment)));
}
