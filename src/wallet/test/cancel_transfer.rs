use super::*;

// Exercise the real DB, BDK signing and RGB stock without a node or proxy server.
fn connect(wallet: &mut Wallet) -> Online {
    let url = s!("http://127.0.0.1:1");
    let indexer_config = IndexerConfig::Esplora { url: url.clone() };
    *wallet.online_data_mut() = Some(OnlineData {
        id: 1,
        indexer: build_indexer(&indexer_config).unwrap(),
        indexer_config,
        resolver: AnyResolver::esplora_blocking(esplora_config(&url)).unwrap(),
        evm_chains: HashMap::new(),
        evm_rpc_urls: HashMap::new(),
        hub_client: None,
        user_role: None,
        vanilla_sync_lookback: 0,
        failed_witness_receive_grace_secs: 0,
        proxy_auth_keys: HashMap::new(),
    });
    Online { id: 1 }
}

fn fund(wallet: &mut Wallet, amounts: &[u64]) {
    let tx = BdkTransaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: BdkOutPoint {
                txid: FAKE_TXID.parse().unwrap(),
                vout: amounts.len() as u32,
            },
            ..Default::default()
        }],
        output: amounts
            .iter()
            .map(|sats| TxOut {
                value: BdkAmount::from_sat(*sats),
                script_pubkey: wallet.get_new_address().unwrap().script_pubkey(),
            })
            .collect(),
    };
    wallet.bdk_wallet_mut().apply_unconfirmed_txs([(tx, 1)]);
    let txn = wallet.database().begin_transaction().unwrap();
    wallet
        .update_db_colored_txos_from_bdk(&txn, false, &HashMap::new())
        .unwrap();
    wallet.persist_and_commit(txn).unwrap();
}

fn prepare_send(initiated: bool, sats: u64) -> (Wallet, Online, i32, Psbt, Vec<String>) {
    MOCK_CONFIRMATIONS.replace(Some(HashMap::new()));
    let mut wallet = PrivateDataDir::new().wallet(true, None);
    let online = connect(&mut wallet);
    fund(&mut wallet, &[1400, 2400]);
    let assets: Vec<_> = ["AAA", "BBB"]
        .iter()
        .map(|ticker| {
            wallet
                .issue_asset_nia(ticker.to_string(), s!("Test asset"), 0, vec![60, 60])
                .unwrap()
                .asset_id
        })
        .collect();
    fund(&mut wallet, &[20_000]);

    let mut receiver = PrivateDataDir::new().wallet(true, None);
    let receive = receiver
        .witness_receive(
            None,
            None,
            Assignment::Any,
            ReceiveAmountPolicy::Whatever,
            default_rcv_expiration(),
            vec![],
            1,
            None,
            None,
            None,
        )
        .unwrap();
    let recipient = Recipient {
        recipient_id: receive.recipient_id,
        witness_data: Some(WitnessData {
            amount_sat: sats,
            blinding: None,
        }),
        assignment: Assignment::Fungible(100),
        transport_endpoints: vec![],
        public_key: None,
        encryption: Encryption::Optional,
        expiration_timestamp: None,
    };
    let txn = wallet.database().begin_transaction().unwrap();
    // Build locally, then attach an unreachable proxy to the persisted send.
    let mut begin = wallet
        .send_begin_impl(
            &txn,
            HashMap::from([(assets[0].clone(), vec![recipient])]),
            false,
            1,
            1,
            Some(default_send_expiration() as i64),
            None,
            true,
        )
        .unwrap();
    let info = &mut begin.info_batch_transfer;
    info.sender_transport_endpoint = Some(s!("rpc://127.0.0.1:1/json-rpc"));
    let recipient = &mut info.transfers.values_mut().next().unwrap().recipients[0];
    recipient.public_key = gen_ed25519().verifying_key().to_bytes().to_vec();
    recipient.transport_endpoints.push(LocalTransportEndpoint {
        transport_type: TransportType::JsonRpc,
        endpoint: s!("http://127.0.0.1:1/json-rpc"),
        used: true,
        usable: true,
    });
    let idx = wallet
        .save_transfer_begin(&txn, &begin.psbt, info, Some(&begin.fascia), None)
        .unwrap();
    let txid = begin.psbt.unsigned_tx.compute_txid().to_string();
    let signed = Psbt::from_str(&wallet.sign_psbt(begin.psbt.to_string(), None).unwrap()).unwrap();
    let tx = signed.clone().extract_tx().unwrap();
    fs::write(
        wallet.get_transfer_dir(&txid).join(SIGNED_TX_FILE),
        hex::encode(bitcoin::consensus::serialize(&tx)),
    )
    .unwrap();
    let mut batch: DbBatchTransferActMod = txn.get_batch_transfer(idx).unwrap().unwrap().into();
    batch.expiration = ActiveValue::Set(Some(1));
    if !initiated {
        batch.status = ActiveValue::Set(TransferStatus::WaitingCounterparty);
        batch.broadcast_deadline = ActiveValue::Set(Some(2));
    }
    txn.update_batch_transfer(&mut batch).unwrap();
    wallet.persist_and_commit(txn).unwrap();
    (wallet, online, idx, signed, assets)
}

fn set_confirmations(txid: &str, count: u64) {
    MOCK_CONFIRMATIONS.with_borrow_mut(|chain| {
        chain.as_mut().unwrap().insert(txid.to_owned(), count);
    });
}

fn stock_assets(wallet: &Wallet, outpoint: BdkOutPoint) -> usize {
    let txn = wallet.database().begin_transaction().unwrap();
    let assets = wallet
        .rgb_stock(&txn)
        .unwrap()
        .assignments_by_contract([outpoint])
        .unwrap();
    txn.commit().unwrap();
    assets.len()
}

#[test]
fn cancel_confirmed() {
    let (mut wallet, online, idx, original, assets) = prepare_send(false, 600);
    assert_eq!(
        wallet.fail_transfers(online, Some(idx), false, true),
        Err(Error::CannotFailBatchTransfer)
    );
    assert!(!wallet.fail_transfers(online, None, false, true).unwrap());
    assert_eq!(original.inputs.len(), 2);
    let dir = wallet.get_wallet_data().data_dir;
    let keys = wallet.get_keys();
    drop(wallet);
    let mut wallet = Wallet::load(&dir, &keys.master_fingerprint, None).unwrap();
    let online = connect(&mut wallet);
    assert_eq!(
        wallet.cancel_transfer(online, idx, 1, true),
        Err(Error::WatchOnly)
    );
    let unsigned = wallet
        .cancel_transfer_begin(online, idx, 1, true)
        .unwrap()
        .unwrap();
    let psbt = Psbt::from_str(&unsigned).unwrap();
    let cancel = &psbt.unsigned_tx;
    let txid = cancel.compute_txid().to_string();
    assert_eq!(cancel.input.len(), 1);
    let input = cancel.input[0].previous_output;
    assert_eq!(
        wallet
            .bdk_wallet()
            .get_utxo(input)
            .unwrap()
            .txout
            .value
            .to_sat(),
        2400
    );
    assert_eq!(cancel.output.len(), 2);
    assert!(cancel.output[0].script_pubkey.is_op_return());
    assert!(
        wallet
            .bdk_wallet()
            .is_mine(cancel.output[1].script_pubkey.clone())
    );
    assert_eq!(
        wallet.cancel_transfer_begin(online, idx, 1, true),
        Err(Error::CannotCancelBatchTransfer)
    );
    assert!(matches!(
        wallet.cancel_transfer_end(online, original.to_string(), true),
        Err(Error::WrongOperation { .. })
    ));
    assert!(matches!(
        wallet.cancel_transfer_end(online, unsigned.clone(), true),
        Err(Error::InvalidPsbt { .. })
    ));
    assert!(matches!(
        wallet.send_end(online, original.to_string()),
        Err(Error::CannotEndTransfer { .. })
    ));
    drop(wallet);
    let signer = Wallet::load(&dir, &keys.master_fingerprint, keys.mnemonic).unwrap();
    let signed = signer.sign_psbt(unsigned, None).unwrap();
    drop(signer);
    let mut wallet = Wallet::load(&dir, &keys.master_fingerprint, None).unwrap();
    let online = connect(&mut wallet);
    assert_eq!(
        wallet.cancel_transfer_end(online, signed, true).unwrap(),
        txid
    );
    let change = BdkOutPoint {
        txid: cancel.compute_txid(),
        vout: 1,
    };
    assert_eq!(stock_assets(&wallet, input), 2);
    assert_eq!(stock_assets(&wallet, change), 0);
    let txn = wallet.database().begin_transaction().unwrap();
    assert!(!txn.get_txo(&change.into()).unwrap().unwrap().exists);
    let reservations = txn.iter_reserved_txos().unwrap();
    assert_eq!(reservations.len(), 2);
    assert!(
        reservations
            .iter()
            .all(|r| r.reserved_for_colored == Some(idx))
    );
    txn.commit().unwrap();
    let transfers = wallet
        .list_transfers(
            AssetFilter::Id(assets[0].clone()),
            TransferScope::BatchTransfer(idx),
        )
        .unwrap();
    assert_eq!(transfers.len(), 1);
    assert_eq!(transfers[0].cancel_txid.as_ref(), Some(&txid));
    assert_eq!(transfers[0].status, TransferStatus::WaitingCounterparty);
    assert_eq!(
        wallet
            .list_transfers(AssetFilter::AnyOrNone, TransferScope::All)
            .unwrap()
            .len(),
        3
    );
    let result = wallet.refresh(online, None, vec![], true).unwrap();
    assert_eq!(result.len(), 1);
    assert_eq!(
        result[&idx],
        RefreshedTransfer {
            updated_status: None,
            failure: None
        }
    );
    assert_eq!(
        wallet.fail_transfers(online, Some(idx), false, true),
        Err(Error::CannotFailBatchTransfer)
    );
    assert_eq!(
        wallet
            .get_asset_balance(assets[0].clone())
            .unwrap()
            .spendable,
        0
    );
    set_confirmations(&txid, 1);
    let result = wallet
        .refresh(online, Some(assets[0].clone()), vec![], true)
        .unwrap();
    assert_eq!(
        result[&idx],
        RefreshedTransfer {
            updated_status: Some(TransferStatus::Failed),
            failure: None
        }
    );
    assert!(
        wallet
            .refresh(online, None, vec![], true)
            .unwrap()
            .is_empty()
    );
    assert_eq!(stock_assets(&wallet, change), 2);
    let txn = wallet.database().begin_transaction().unwrap();
    assert!(txn.iter_reserved_txos().unwrap().is_empty());
    assert!(txn.get_cancel(idx).unwrap().unwrap().status.settled());
    assert!(txn.get_txo(&change.into()).unwrap().unwrap().exists);
    txn.commit().unwrap();
    assert!(wallet.delete_transfers(Some(idx), false).unwrap());
    for asset in assets {
        assert_eq!(
            wallet.get_asset_balance(asset).unwrap(),
            Balance {
                settled: 120,
                future: 120,
                spendable: 120
            }
        );
    }
}

#[test]
fn interrupted_send_original_wins() {
    let (mut wallet, online, idx, original, assets) = prepare_send(true, 600);
    assert!(!wallet.fail_transfers(online, None, false, true).unwrap());
    assert_eq!(
        wallet.fail_transfers(online, Some(idx), false, true),
        Err(Error::CannotFailBatchTransfer)
    );
    // Both original inputs and an extra fee input are needed at this rate.
    let txid = wallet
        .cancel_transfer(online, idx, 20, true)
        .unwrap()
        .unwrap();
    let cancel = wallet
        .get_signed_tx(&wallet.get_transfer_dir(&txid))
        .unwrap();
    assert_eq!(cancel.input.len(), 3);
    let txn = wallet.database().begin_transaction().unwrap();
    assert!(
        txn.get_batch_transfer(idx)
            .unwrap()
            .unwrap()
            .status
            .initiated()
    );
    let cancel_idx = txn.get_cancel(idx).unwrap().unwrap().idx;
    let reservations = txn.iter_reserved_txos().unwrap();
    assert_eq!(reservations.len(), 3);
    assert_eq!(
        reservations
            .iter()
            .filter(|r| r.reserved_for_colored == Some(cancel_idx))
            .count(),
        1
    );
    txn.commit().unwrap();
    let original_txid = original.unsigned_tx.compute_txid().to_string();
    MOCK_CONFIRMATIONS.replace(Some(HashMap::from([(original_txid.clone(), 0)])));
    let result = wallet.refresh(online, None, vec![], true).unwrap();
    assert_eq!(
        result[&idx],
        RefreshedTransfer {
            updated_status: Some(TransferStatus::WaitingConfirmations),
            failure: None
        }
    );
    let txn = wallet.database().begin_transaction().unwrap();
    assert!(txn.get_cancel(idx).unwrap().unwrap().failed());
    assert!(txn.iter_reserved_txos().unwrap().is_empty());
    txn.commit().unwrap();
    assert_eq!(
        stock_assets(
            &wallet,
            BdkOutPoint {
                txid: cancel.compute_txid(),
                vout: 1
            }
        ),
        0
    );
    set_confirmations(&original_txid, 1);
    assert_eq!(
        wallet.refresh(online, None, vec![], true).unwrap()[&idx].updated_status,
        Some(TransferStatus::Settled)
    );
    assert_eq!(
        wallet
            .get_asset_balance(assets[0].clone())
            .unwrap()
            .spendable,
        20
    );
    assert_eq!(
        wallet
            .get_asset_balance(assets[1].clone())
            .unwrap()
            .spendable,
        120
    );
    assert!(
        wallet
            .bdk_wallet()
            .get_utxo(BdkOutPoint {
                txid: cancel.compute_txid(),
                vout: 1
            })
            .is_none()
    );
}

#[test]
fn original_seen_before_begin_or_end() {
    for before_begin in [true, false] {
        let (mut wallet, online, idx, original, _) = prepare_send(false, 600);
        let unsigned = if before_begin {
            None
        } else {
            // At this fee rate one input would leave dust. Use the other original
            // input in preference to the much larger free UTXO.
            let psbt = wallet
                .cancel_transfer_begin(online, idx, 14, true)
                .unwrap()
                .unwrap();
            let cancel = Psbt::from_str(&psbt).unwrap();
            assert_eq!(cancel.inputs.len(), 2);
            assert!(
                cancel
                    .unsigned_tx
                    .input
                    .iter()
                    .all(|i| original.unsigned_tx.input.contains(i))
            );
            Some(psbt)
        };
        set_confirmations(&original.unsigned_tx.compute_txid().to_string(), 0);
        if let Some(psbt) = unsigned {
            let signed = wallet.sign_psbt(psbt, None).unwrap();
            assert_eq!(
                wallet.cancel_transfer_end(online, signed, true),
                Err(Error::CannotCancelBatchTransfer)
            );
        } else {
            assert_eq!(
                wallet.cancel_transfer_begin(online, idx, 1, true),
                Err(Error::CannotCancelBatchTransfer)
            );
        }
        let txn = wallet.database().begin_transaction().unwrap();
        assert!(
            txn.get_batch_transfer(idx)
                .unwrap()
                .unwrap()
                .waiting_confirmations()
        );
        assert_eq!(
            txn.get_cancel(idx).unwrap().map(|b| b.failed()),
            (!before_begin).then_some(true)
        );
        txn.commit().unwrap();
    }
}

#[test]
fn cancel_spends_only_fee_input() {
    let (mut wallet, online, idx, original, assets) = prepare_send(false, 5000);
    assert_eq!(original.inputs.len(), 3);
    let txid = wallet
        .cancel_transfer(online, idx, 1, true)
        .unwrap()
        .unwrap();
    let dir = wallet.get_transfer_dir(&txid);
    let tx = wallet.get_signed_tx(&dir).unwrap();
    assert_eq!(tx.input.len(), 1);
    assert_eq!(stock_assets(&wallet, tx.input[0].previous_output), 0);
    assert_eq!(tx.output.len(), 2);
    assert!(tx.output[0].script_pubkey.is_op_return());
    assert!(!dir.join(FASCIA_FILE).exists());
    set_confirmations(&txid, 1);
    assert_eq!(
        wallet
            .refresh(online, Some(assets[0].clone()), vec![], true)
            .unwrap()[&idx]
            .updated_status,
        Some(TransferStatus::Failed)
    );
    assert_eq!(
        wallet
            .get_asset_balance(assets[0].clone())
            .unwrap()
            .spendable,
        120
    );
}

#[test]
fn lost_operation_after_deadline_requires_evidence_of_revocation() {
    let (mut wallet, _, idx, _, _) = prepare_send(false, 600);
    let txn = wallet.database().begin_transaction().unwrap();
    let original = txn.get_batch_transfer(idx).unwrap().unwrap();
    let resolve = |wallet: &mut Wallet| {
        wallet.settle_untrusted_batch(&txn, &original, "lost operation", Error::OperationNotFound)
    };
    assert_eq!(resolve(&mut wallet), Err(Error::OperationNotFound));
    assert_eq!(txn.iter_reserved_txos().unwrap().len(), 2);

    // send_end can have revoked the TX after a failed consignment post.
    let dir = wallet.get_transfer_dir(original.txid.as_deref().unwrap());
    fs::write(dir.join(SEND_CANCELLED_FILE), b"revoked").unwrap();
    assert!(resolve(&mut wallet).unwrap().failed());
    assert!(txn.iter_reserved_txos().unwrap().is_empty());
}

#[test]
fn externally_broadcast_cancel_recovers_after_interrupted_end() {
    let (mut wallet, online, idx, _, _) = prepare_send(true, 600);
    let unsigned = wallet
        .cancel_transfer_begin(online, idx, 1, true)
        .unwrap()
        .unwrap();
    let cancel = Psbt::from_str(&unsigned).unwrap().unsigned_tx;
    let txid = cancel.compute_txid();
    let dir = wallet.get_transfer_dir(&txid.to_string());
    // The signer broadcasts independently, leaving the cancellation Initiated.
    set_confirmations(&txid.to_string(), 1);
    let fascia = fs::read(dir.join(FASCIA_FILE)).unwrap();
    fs::remove_file(dir.join(FASCIA_FILE)).unwrap();
    let result = wallet.refresh(online, None, vec![], true).unwrap();
    assert!(result[&idx].failure.is_some());
    assert_eq!(stock_assets(&wallet, cancel.input[0].previous_output), 2);
    let txn = wallet.database().begin_transaction().unwrap();
    assert_eq!(txn.iter_reserved_txos().unwrap().len(), 2);
    assert!(txn.get_cancel(idx).unwrap().unwrap().status.initiated());
    txn.commit().unwrap();
    fs::write(dir.join(FASCIA_FILE), fascia).unwrap();
    let result = wallet.refresh(online, None, vec![], true).unwrap();
    assert_eq!(result[&idx].updated_status, Some(TransferStatus::Failed));
    assert_eq!(stock_assets(&wallet, BdkOutPoint { txid, vout: 1 }), 2);
}

#[test]
fn initiated_requires_a_signed_non_donation_proxy_send() {
    let (mut wallet, online, idx, original, _) = prepare_send(true, 600);
    let dir = wallet.get_transfer_dir(&original.unsigned_tx.compute_txid().to_string());
    let path = dir.join(TRANSFER_DATA_FILE);
    let mut info: InfoBatchTransfer = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    info.donation = true;
    fs::write(&path, serde_json::to_vec(&info).unwrap()).unwrap();
    assert_eq!(
        wallet.cancel_transfer_begin(online, idx, 1, true),
        Err(Error::CannotCancelBatchTransfer)
    );
    info.donation = false;
    fs::write(&path, serde_json::to_vec(&info).unwrap()).unwrap();
    fs::remove_file(dir.join(SIGNED_TX_FILE)).unwrap();
    assert_eq!(
        wallet.cancel_transfer_begin(online, idx, 1, true),
        Err(Error::CannotCancelBatchTransfer)
    );
    assert!(wallet.fail_transfers(online, None, false, true).unwrap());
}
