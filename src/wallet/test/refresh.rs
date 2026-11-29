use super::*;

mod ack_point_of_no_return {
    use super::*;
    use std::cell::Cell;

    #[derive(Clone, Copy)]
    enum Reply {
        Released,
        ReleasedWithoutExpiration,
        NoTransaction,
        NoTransactionWithExpiration,
        NotFound,
        Expired,
        Nacked,
        Failed,
    }

    #[derive(Clone, Copy)]
    enum BroadcastFailure {
        LowFee,
        Conflict,
    }

    struct TestWallet {
        wallet: Wallet,
        reply: Cell<Reply>,
        broadcast_failure: Cell<Option<BroadcastFailure>>,
        ack_posts: RefCell<Vec<bool>>,
        broadcasts: Cell<usize>,
        broadcast_transactions: RefCell<Vec<BdkTransaction>>,
        confirmations: Cell<Option<u64>>,
        confirmation_failure: Cell<bool>,
        raw_tx: RefCell<Result<Option<BdkTransaction>, Error>>,
        input_spent: Cell<Option<bool>>,
        expires_at: i64,
        released_tx: RefCell<BdkTransaction>,
    }

    impl TestWallet {
        fn reopen(self) -> Self {
            let data_dir = self.wallet.get_wallet_data().data_dir;
            let fingerprint = self
                .wallet
                .get_wallet_dir()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .to_string();
            let mnemonic = self.wallet.keys.mnemonic.clone();
            drop(self.wallet);
            Self {
                wallet: Wallet::load(&data_dir, &fingerprint, mnemonic).unwrap(),
                ..self
            }
        }
    }

    impl WalletCore for TestWallet {
        fn internals(&self) -> &WalletInternals {
            self.wallet.internals()
        }

        fn internals_mut(&mut self) -> &mut WalletInternals {
            self.wallet.internals_mut()
        }
    }

    impl WalletBackup for TestWallet {}
    impl WalletOffline for TestWallet {}

    impl WalletOnline for TestWallet {
        fn wallet_specific_consistency_checks(&mut self, _txn: &DbTxn) -> Result<(), Error> {
            Ok(())
        }

        fn sign_and_post_ack(
            &self,
            _sender_proxy: &str,
            _transfer_id: &str,
            ack: bool,
            _consignment_hash: &str,
            recipient_seed: &[u8],
        ) -> Result<PostAckResponse, Error> {
            self.ack_posts.borrow_mut().push(ack);
            if !ack {
                return Err(Error::ProxyCannotChange {
                    details: s!("an ACK is already recorded"),
                });
            }
            if matches!(self.reply.get(), Reply::Nacked) {
                return Err(Error::ProxyCannotChange {
                    details: s!("a NACK is already recorded"),
                });
            }
            if matches!(self.reply.get(), Reply::Failed) {
                return Err(Error::Proxy {
                    details: s!("ACK post failed"),
                });
            }
            if matches!(self.reply.get(), Reply::NotFound) {
                return Err(Error::OperationNotFound);
            }
            if matches!(self.reply.get(), Reply::Expired) {
                return Err(Error::OperationExpired);
            }
            let released = matches!(
                self.reply.get(),
                Reply::Released | Reply::ReleasedWithoutExpiration
            );
            let (signed_tx, signed_tx_hash, sender_pk) = if released {
                let sender_sk = ed25519_from_seed(&[43; 32]);
                let seed: [u8; 32] = recipient_seed.try_into().unwrap();
                let recipient_vk = ed25519_from_seed(&seed).verifying_key();
                let derived = derive_shared(&sender_sk, &recipient_vk)?;
                let tx_bytes =
                    bdk_wallet::bitcoin::consensus::serialize(&*self.released_tx.borrow());
                let hash = sha256_digest(&tx_bytes);
                let encrypted = encrypt_blob(&tx_bytes, &derived.sym_key, &hash)?;
                (
                    Some(general_purpose::STANDARD.encode(encrypted)),
                    Some(hex::encode(hash)),
                    Some(hex::encode(sender_sk.verifying_key().to_bytes())),
                )
            } else {
                (None, None, None)
            };
            Ok(PostAckResponse {
                result: true,
                signed_tx,
                signed_tx_hash,
                sender_pk,
                expires_at: matches!(
                    self.reply.get(),
                    Reply::Released | Reply::NoTransactionWithExpiration
                )
                .then(|| self.expires_at.to_string()),
            })
        }

        fn broadcast_tx(&self, tx: BdkTransaction) -> Result<BdkTransaction, Error> {
            self.broadcast_transactions.borrow_mut().push(tx.clone());
            self.broadcasts.set(self.broadcasts.get() + 1);
            match self.broadcast_failure.get() {
                Some(BroadcastFailure::LowFee) => Err(Error::MinFeeNotMet {
                    txid: tx.compute_txid().to_string(),
                }),
                Some(BroadcastFailure::Conflict) => Err(Error::FailedBroadcast {
                    details: s!("txn-mempool-conflict"),
                }),
                None => Ok(tx),
            }
        }

        fn tx_confirmations(&self, _txid: &str) -> Result<Option<u64>, Error> {
            if self.confirmation_failure.get() {
                return Err(Error::Indexer {
                    details: s!("chain lookup unavailable"),
                });
            }
            Ok(self.confirmations.get())
        }

        fn chain_tx(&self, _txid: &str) -> Result<Option<BdkTransaction>, Error> {
            self.raw_tx.borrow().clone()
        }

        fn received_consignment_tx(
            &self,
            _batch: &DbBatchTransfer,
            _transfer: &DbTransfer,
        ) -> Result<Option<BdkTransaction>, Error> {
            Ok(Some(transaction()))
        }

        fn output_spent_on_chain(&self, _outpoint: &BdkOutPoint) -> Result<bool, Error> {
            self.input_spent.get().ok_or_else(|| Error::Indexer {
                details: s!("cannot check for a confirmed conflicting spend"),
            })
        }

        fn wait_consignment(
            &self,
            txn: &DbTxn,
            batch: &DbBatchTransfer,
            data: &DbData,
        ) -> Result<Option<DbBatchTransfer>, Error> {
            let (asset_transfer, transfer) =
                batch.get_incoming_transfer(&data.asset_transfers, &data.transfers)?;
            stage_receive_state(txn, &transfer)?;
            let mut updated_asset_transfer: DbAssetTransferActMod = asset_transfer.into();
            updated_asset_transfer.asset_id = ActiveValue::Set(Some(s!("received-asset")));
            txn.update_asset_transfer(&mut updated_asset_transfer)?;
            let mut updated_batch: DbBatchTransferActMod = batch.clone().into();
            updated_batch.txid = ActiveValue::Set(Some(transaction().compute_txid().to_string()));
            txn.update_batch_transfer(&mut updated_batch)?;
            self.refuse_consignment(
                txn,
                &receive_mode(),
                &transfer,
                batch.operation_secret_key.as_deref().unwrap_or_default(),
                &mut updated_batch,
                false,
            )
        }

        fn wait_ack(
            &mut self,
            txn: &DbTxn,
            batch: &DbBatchTransfer,
            _data: &DbData,
        ) -> Result<Option<DbBatchTransfer>, Error> {
            for transfer in txn.get_batch_transfer_transfers(batch.idx)? {
                let mut updated: DbTransferActMod = transfer.into();
                updated.ack = ActiveValue::Set(Some(true));
                updated.ack_signature = ActiveValue::Set(Some(vec![1; 64]));
                txn.update_transfer(&mut updated)?;
            }
            self.try_complete_batch(txn, batch, &txn.get_batch_transfer_transfers(batch.idx)?)
        }

        fn broadcast_batch(
            &mut self,
            txn: &DbTxn,
            batch: &DbBatchTransfer,
        ) -> Result<DbBatchTransfer, Error> {
            self.broadcast_tx(transaction())?;
            let mut updated: DbBatchTransferActMod = batch.clone().into();
            updated.status = ActiveValue::Set(TransferStatus::WaitingConfirmations);
            txn.update_batch_transfer(&mut updated)
        }

        fn complete_batch_if_tx_on_chain(
            &mut self,
            _txn: &DbTxn,
            _batch: &DbBatchTransfer,
        ) -> Result<Option<DbBatchTransfer>, Error> {
            assert!(self.confirmations.get().is_none());
            Ok(None)
        }
    }

    fn transaction() -> BdkTransaction {
        BdkTransaction {
            version: bdk_wallet::bitcoin::transaction::Version::TWO,
            lock_time: bdk_wallet::bitcoin::absolute::LockTime::ZERO,
            input: vec![bdk_wallet::bitcoin::TxIn::default()],
            output: vec![],
        }
    }

    fn receive_mode() -> ReceiveMode {
        ReceiveMode::Proxy(ProxyReceiveData {
            proxy_url: s!("http://unused-proxy.invalid"),
            sender_proxy: s!("http://unused-proxy.invalid"),
            sender_pubkey: s!("sender key"),
            transfer_id: s!("transfer-id"),
            consignment_hash: s!("consignment hash"),
            recipient_encryption: Encryption::Optional,
            batch: false,
        })
    }

    fn fixture(
        reply: Reply,
        failure: Option<BroadcastFailure>,
    ) -> (TestWallet, DbBatchTransfer, DbTransfer, ReceiveMode) {
        let data_dir = PrivateDataDir::new();
        let mut wallet = data_dir.wallet(true, None);
        wallet
            .witness_receive(
                None,
                None,
                Assignment::Any,
                (now().unix_timestamp() + 3600) as u64,
                vec![],
                MIN_CONFIRMATIONS,
                None,
                None,
                None,
            )
            .unwrap();
        let txn = wallet.database().begin_transaction().unwrap();
        let mut batch: DbBatchTransferActMod =
            txn.iter_batch_transfers().unwrap().pop().unwrap().into();
        batch.operation_secret_key = ActiveValue::Set(Some(vec![42; 32]));
        batch.txid = ActiveValue::Set(Some(transaction().compute_txid().to_string()));
        let batch = txn.update_batch_transfer(&mut batch).unwrap();
        let mut transfer: DbTransferActMod = txn.iter_transfers().unwrap().pop().unwrap().into();
        transfer.consignment_hash = ActiveValue::Set(Some(s!("consignment hash")));
        transfer.proxy_transfer_id = ActiveValue::Set(Some(s!("transfer-id")));
        transfer.invoice_string = ActiveValue::Set(None);
        let transfer = txn.update_transfer(&mut transfer).unwrap();
        fs::create_dir_all(wallet.get_receive_dir(&transfer)).unwrap();
        let sender_proxy = "http://unused-proxy.invalid";
        wallet
            .save_sender_transport_endpoint(&txn, transfer.idx, sender_proxy)
            .unwrap();
        txn.commit().unwrap();
        MOCK_RETENTION_GRACE.replace(Some(86400));
        (
            TestWallet {
                wallet,
                reply: Cell::new(reply),
                broadcast_failure: Cell::new(failure),
                ack_posts: RefCell::new(vec![]),
                broadcasts: Cell::new(0),
                broadcast_transactions: RefCell::new(vec![]),
                confirmations: Cell::new(None),
                confirmation_failure: Cell::new(false),
                raw_tx: RefCell::new(Ok(None)),
                input_spent: Cell::new(Some(false)),
                expires_at: batch.expiration.unwrap() - 60,
                released_tx: RefCell::new(transaction()),
            },
            batch,
            transfer,
            receive_mode(),
        )
    }

    fn stage_receive_state(txn: &DbTxn, transfer: &DbTransfer) -> Result<(), Error> {
        txn.set_asset(DbAssetActMod {
            id: ActiveValue::Set(s!("received-asset")),
            schema: ActiveValue::Set(AssetSchema::Nia),
            added_at: ActiveValue::Set(0),
            initial_supply: ActiveValue::Set(s!("1")),
            name: ActiveValue::Set(s!("received asset")),
            precision: ActiveValue::Set(0),
            timestamp: ActiveValue::Set(0),
            ..Default::default()
        })?;
        let txo_idx = txn.set_txo(DbTxoActMod {
            txid: ActiveValue::Set(transaction().compute_txid().to_string()),
            vout: ActiveValue::Set(0),
            btc_amount: ActiveValue::Set(s!("1000")),
            spent: ActiveValue::Set(false),
            exists: ActiveValue::Set(true),
            pending_witness: ActiveValue::Set(true),
            ..Default::default()
        })?;
        txn.set_coloring(DbColoringActMod {
            txo_idx: ActiveValue::Set(txo_idx),
            asset_transfer_idx: ActiveValue::Set(transfer.asset_transfer_idx),
            r#type: ActiveValue::Set(ColoringType::Receive),
            assignment: ActiveValue::Set(Assignment::Fungible(1)),
            ..Default::default()
        })?;
        Ok(())
    }

    fn refresh_received(wallet: &mut TestWallet) -> RefreshedTransfer {
        let txn = wallet.database().begin_transaction().unwrap();
        let result = wallet
            .refresh_impl(
                &txn,
                None,
                vec![
                    RefreshFilter {
                        status: RefreshTransferStatus::WaitingBroadcast,
                        incoming: true,
                    },
                    RefreshFilter {
                        status: RefreshTransferStatus::WaitingConfirmations,
                        incoming: true,
                    },
                ],
                true,
            )
            .unwrap();
        txn.commit().unwrap();
        assert_eq!(result.len(), 1);
        result.into_values().next().unwrap()
    }

    fn accepted_receive_without_tx() -> (TestWallet, DbBatchTransfer, DbTransfer) {
        let (wallet, batch, transfer, mode) =
            fixture(Reply::NoTransaction, Some(BroadcastFailure::LowFee));
        let txn = wallet.database().begin_transaction().unwrap();
        stage_receive_state(&txn, &transfer).unwrap();
        let accepted = wallet
            .ack_consignment(
                &txn,
                &batch,
                &transfer,
                &mut batch.clone().into(),
                &mode,
                &[42; 32],
                None,
                false,
            )
            .unwrap()
            .unwrap();
        txn.commit().unwrap();
        (wallet, accepted, transfer)
    }

    #[test]
    #[parallel]
    fn mempool_receive_is_retained_through_eviction_and_cache_failure() {
        for write_failure in [false, true] {
            let (mut wallet, batch, transfer) = accepted_receive_without_tx();
            let path = wallet.get_received_signed_tx_path(&transfer);
            if write_failure {
                fs::create_dir(&path).unwrap();
            }
            let txn = wallet.database().begin_transaction().unwrap();
            let mut updated: DbBatchTransferActMod = batch.into();
            updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 1));
            updated.broadcast_deadline = ActiveValue::Set(Some(now().unix_timestamp() - 86401));
            txn.update_batch_transfer(&mut updated).unwrap();
            txn.commit().unwrap();

            wallet.confirmations.set(Some(0));
            *wallet.raw_tx.borrow_mut() = Ok(Some(transaction()));
            let refreshed = refresh_received(&mut wallet);
            assert_eq!(
                refreshed.updated_status,
                Some(TransferStatus::WaitingConfirmations)
            );
            assert!(refreshed.failure.is_none());
            assert_eq!(path.is_file(), !write_failure);
            if write_failure {
                fs::remove_dir(&path).unwrap();
            } else {
                assert_eq!(
                    fs::read(&path).unwrap(),
                    bdk_wallet::bitcoin::consensus::serialize(&transaction())
                );
            }

            let mut wallet = wallet.reopen();
            wallet.confirmations.set(None);
            *wallet.raw_tx.borrow_mut() = Ok(None);
            wallet.reply.set(Reply::Failed);
            let refreshed = refresh_received(&mut wallet);
            assert_eq!(refreshed.updated_status, None);
            assert!(refreshed.failure.is_none());
            assert_eq!(*wallet.ack_posts.borrow(), vec![true]);

            wallet.input_spent.set(Some(true));
            let refreshed = refresh_received(&mut wallet);
            assert_eq!(refreshed.updated_status, Some(TransferStatus::Failed));
            assert!(refreshed.failure.is_none());
        }
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn legacy_observed_receive_uses_consignment_after_tx_eviction() {
        let (mut wallet, batch, transfer) = accepted_receive_without_tx();
        let txn = wallet.database().begin_transaction().unwrap();
        let mut updated: DbBatchTransferActMod = batch.into();
        updated.status = ActiveValue::Set(TransferStatus::WaitingConfirmations);
        txn.update_batch_transfer(&mut updated).unwrap();
        txn.commit().unwrap();
        assert!(!wallet.get_received_signed_tx_path(&transfer).exists());
        wallet.input_spent.set(None);
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, None);
        assert!(matches!(refreshed.failure, Some(Error::Indexer { .. })));
        wallet.input_spent.set(Some(true));
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, Some(TransferStatus::Failed));
        assert!(refreshed.failure.is_none());
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn acked_receive_survives_proxy_loss_and_invoice_expiry() {
        let (mut wallet, batch, _) = accepted_receive_without_tx();
        wallet.reply.set(Reply::Failed);
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, None);
        assert!(matches!(refreshed.failure, Some(Error::Proxy { .. })));
        let txn = wallet.database().begin_transaction().unwrap();
        let mut updated: DbBatchTransferActMod = batch.clone().into();
        updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 1));
        txn.update_batch_transfer(&mut updated).unwrap();
        txn.commit().unwrap();

        wallet.confirmation_failure.set(true);
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, None);
        assert!(matches!(refreshed.failure, Some(Error::Indexer { .. })));
        let txn = wallet.database().begin_transaction().unwrap();
        assert!(
            !wallet
                .fail_transfers_impl(&txn, None, false, true)
                .unwrap()
                .transfers_changed
        );
        assert!(
            wallet
                .fail_transfers_impl(&txn, Some(batch.idx), false, true)
                .unwrap()
                .cannot_fail
        );
        txn.commit().unwrap();

        wallet.confirmation_failure.set(false);
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, None);
        assert!(matches!(refreshed.failure, Some(Error::Proxy { .. })));
        wallet.input_spent.set(Some(true));
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, Some(TransferStatus::Failed));
        assert!(refreshed.failure.is_none());
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn accepted_tx_retries_survive_reopen_and_expiry() {
        for (reply, donation, out_of_band) in [
            (Reply::Released, false, false),
            (Reply::NoTransaction, true, false),
            (Reply::NotFound, true, false),
            (Reply::NoTransaction, true, true),
        ] {
            for failure in [BroadcastFailure::LowFee, BroadcastFailure::Conflict] {
                let (wallet, batch, transfer, mode) = fixture(reply, Some(failure));
                let mode = if out_of_band {
                    ReceiveMode::OutOfBand {
                        media_file_paths: vec![],
                    }
                } else {
                    mode
                };
                let txn = wallet.database().begin_transaction().unwrap();
                txn.with_savepoint(|sp| {
                    stage_receive_state(sp, &transfer)?;
                    wallet.ack_consignment(
                        sp,
                        &batch,
                        &transfer,
                        &mut batch.clone().into(),
                        &mode,
                        &[42; 32],
                        donation.then(transaction),
                        false,
                    )
                })
                .unwrap();
                txn.commit().unwrap();
                assert_eq!(wallet.broadcasts.get(), 1);
                let mut wallet = wallet.reopen();
                wallet.reply.set(Reply::Failed);
                let txn = wallet.database().begin_transaction().unwrap();
                let saved = txn.iter_batch_transfers().unwrap().remove(0);
                assert_eq!(saved.status, TransferStatus::WaitingConfirmations);
                assert_eq!(
                    saved.broadcast_deadline,
                    if donation {
                        None
                    } else {
                        Some(wallet.expires_at + 86400)
                    }
                );
                let mut updated: DbBatchTransferActMod = saved.into();
                updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 1));
                updated.broadcast_deadline = ActiveValue::Set(Some(now().unix_timestamp() - 1));
                txn.update_batch_transfer(&mut updated).unwrap();
                let bulk = wallet.fail_transfers_impl(&txn, None, false, true).unwrap();
                assert!(!bulk.transfers_changed);
                assert!(
                    wallet
                        .fail_transfers_impl(&txn, Some(batch.idx), false, true)
                        .unwrap()
                        .cannot_fail
                );
                txn.commit().unwrap();

                for attempt in 2..=3 {
                    let refreshed = refresh_received(&mut wallet);
                    assert_eq!(refreshed.updated_status, None);
                    assert!(refreshed.failure.is_none());
                    assert_eq!(wallet.broadcasts.get(), attempt);
                    wallet.broadcast_failure.set(None);
                }
                assert_eq!(
                    *wallet.ack_posts.borrow(),
                    vec![true; usize::from(!out_of_band)]
                );
                assert!(
                    wallet
                        .broadcast_transactions
                        .borrow()
                        .iter()
                        .all(|tx| *tx == transaction())
                );
                assert_eq!(
                    fs::read(wallet.get_received_signed_tx_path(&transfer)).unwrap(),
                    bdk_wallet::bitcoin::consensus::serialize(&transaction())
                );
                let txn = wallet.database().begin_transaction().unwrap();
                assert_eq!(txn.iter_transfers().unwrap()[0].ack, Some(true));
                assert_eq!(txn.iter_assets().unwrap().len(), 1);
                assert_eq!(txn.iter_colorings().unwrap().len(), 1);
                assert_eq!(
                    txn.iter_batch_transfers().unwrap()[0].status,
                    TransferStatus::WaitingConfirmations
                );
                txn.commit().unwrap();
            }
        }
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn awaiting_tx_advances_only_on_new_information() {
        let (mut wallet, batch, transfer, mode) =
            fixture(Reply::NoTransaction, Some(BroadcastFailure::LowFee));
        let txn = wallet.database().begin_transaction().unwrap();
        wallet
            .ack_consignment(
                &txn,
                &batch,
                &transfer,
                &mut batch.clone().into(),
                &mode,
                &[42; 32],
                None,
                false,
            )
            .unwrap();
        txn.commit().unwrap();
        for (reply, expected) in [
            (
                Reply::NoTransactionWithExpiration,
                Some(TransferStatus::WaitingBroadcast),
            ),
            (Reply::NoTransactionWithExpiration, None),
            (Reply::Released, Some(TransferStatus::WaitingConfirmations)),
            (Reply::Failed, None),
        ] {
            wallet.reply.set(reply);
            let refreshed = refresh_received(&mut wallet);
            assert_eq!(refreshed.updated_status, expected);
            assert!(refreshed.failure.is_none());
        }
        assert_eq!(*wallet.ack_posts.borrow(), vec![true; 4]);
        let txn = wallet.database().begin_transaction().unwrap();
        let saved = txn.iter_batch_transfers().unwrap().remove(0);
        assert_eq!(saved.status, TransferStatus::WaitingConfirmations);
        assert_eq!(saved.broadcast_deadline, Some(wallet.expires_at + 86400));
        txn.commit().unwrap();
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn pending_cache_is_reconciled_without_trusting_stale_tx() {
        MOCK_CONFIRMATION_MARGIN.replace(Some(0));
        for legacy_donation in [false, true] {
            for stale in [false, true] {
                for targeted in [false, true] {
                    let (mut wallet, batch, transfer, _) =
                        fixture(Reply::NotFound, Some(BroadcastFailure::LowFee));
                    let mut saved_tx = transaction();
                    if stale {
                        saved_tx.lock_time =
                            bdk_wallet::bitcoin::absolute::LockTime::from_consensus(1);
                    }
                    let path = if legacy_donation {
                        wallet.get_received_donation_tx_path(&transfer)
                    } else {
                        wallet.get_received_signed_tx_path(&transfer)
                    };
                    fs::write(path, bdk_wallet::bitcoin::consensus::serialize(&saved_tx)).unwrap();
                    let txn = wallet.database().begin_transaction().unwrap();
                    let mut updated: DbBatchTransferActMod = batch.clone().into();
                    updated.status = ActiveValue::Set(TransferStatus::WaitingBroadcast);
                    updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 1));
                    updated.broadcast_deadline =
                        ActiveValue::Set(legacy_donation.then(|| now().unix_timestamp() - 1));
                    txn.update_batch_transfer(&mut updated).unwrap();
                    let outcome = wallet
                        .fail_transfers_impl(&txn, targeted.then_some(batch.idx), false, true)
                        .unwrap();
                    assert_eq!(outcome.cannot_fail, targeted);
                    if !targeted || !stale {
                        assert_eq!(outcome.transfers_changed, !stale);
                    }
                    txn.commit().unwrap();
                    let txn = wallet.database().begin_transaction().unwrap();
                    assert_eq!(
                        txn.iter_batch_transfers().unwrap()[0].status,
                        if stale {
                            TransferStatus::WaitingBroadcast
                        } else {
                            TransferStatus::WaitingConfirmations
                        }
                    );
                    assert_eq!(
                        *wallet.broadcast_transactions.borrow(),
                        if stale { vec![] } else { vec![transaction()] }
                    );
                    txn.commit().unwrap();
                }
            }
        }
        MOCK_CONFIRMATION_MARGIN.replace(None);
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn held_tx_fails_only_after_confirmed_conflict() {
        let (mut wallet, batch, transfer, mode) = fixture(
            Reply::ReleasedWithoutExpiration,
            Some(BroadcastFailure::LowFee),
        );
        let txn = wallet.database().begin_transaction().unwrap();
        wallet
            .ack_consignment(
                &txn,
                &batch,
                &transfer,
                &mut batch.clone().into(),
                &mode,
                &[42; 32],
                None,
                false,
            )
            .unwrap();
        txn.commit().unwrap();
        wallet.input_spent.set(None);
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, None);
        assert!(matches!(refreshed.failure, Some(Error::Indexer { .. })));
        wallet.input_spent.set(Some(true));
        wallet.confirmations.set(Some(1));
        assert!(
            !wallet
                .received_tx_inputs_spent_elsewhere(&transaction())
                .unwrap()
        );
        wallet.confirmations.set(None);
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(refreshed.updated_status, Some(TransferStatus::Failed));
        assert!(refreshed.failure.is_none());
        let txn = wallet.database().begin_transaction().unwrap();
        assert_eq!(
            txn.iter_batch_transfers().unwrap()[0].status,
            TransferStatus::Failed
        );
        txn.commit().unwrap();
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn released_tx_must_match_validated_receive() {
        let (mut wallet, batch, transfer, mode) = fixture(Reply::ReleasedWithoutExpiration, None);
        wallet.released_tx.borrow_mut().lock_time =
            bdk_wallet::bitcoin::absolute::LockTime::from_consensus(1);
        let txn = wallet.database().begin_transaction().unwrap();
        stage_receive_state(&txn, &transfer).unwrap();
        let accepted = wallet
            .ack_consignment(
                &txn,
                &batch,
                &transfer,
                &mut batch.clone().into(),
                &mode,
                &[42; 32],
                None,
                false,
            )
            .unwrap()
            .unwrap();
        assert_eq!(accepted.status, TransferStatus::WaitingBroadcast);
        txn.commit().unwrap();
        assert!(!wallet.get_received_signed_tx_path(&transfer).exists());
        assert_eq!(wallet.broadcasts.get(), 0);
        *wallet.released_tx.borrow_mut() = transaction();
        let refreshed = refresh_received(&mut wallet);
        assert_eq!(
            refreshed.updated_status,
            Some(TransferStatus::WaitingConfirmations)
        );
        assert!(refreshed.failure.is_none());
        let txn = wallet.database().begin_transaction().unwrap();
        assert_eq!(txn.iter_transfers().unwrap()[0].ack, Some(true));
        assert_eq!(txn.iter_assets().unwrap().len(), 1);
        assert_eq!(txn.iter_colorings().unwrap().len(), 1);
        txn.commit().unwrap();
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn donation_save_failure_prevents_ack() {
        let (wallet, batch, transfer, mode) = fixture(Reply::NoTransaction, None);
        fs::create_dir(wallet.get_received_signed_tx_path(&transfer)).unwrap();
        let txn = wallet.database().begin_transaction().unwrap();
        let result = txn.with_savepoint(|sp| {
            wallet.ack_consignment(
                sp,
                &batch,
                &transfer,
                &mut batch.clone().into(),
                &mode,
                &[42; 32],
                Some(transaction()),
                false,
            )
        });
        assert!(result.is_err());
        txn.commit().unwrap();
        assert!(wallet.ack_posts.borrow().is_empty());
        assert_eq!(wallet.broadcasts.get(), 0);
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn unsuccessful_ack_still_rolls_back_receive_state() {
        let (wallet, batch, transfer, mode) = fixture(Reply::Failed, None);
        let txn = wallet.database().begin_transaction().unwrap();
        let result = txn.with_savepoint(|sp| {
            stage_receive_state(sp, &transfer)?;
            wallet.ack_consignment(
                sp,
                &batch,
                &transfer,
                &mut batch.clone().into(),
                &mode,
                &[42; 32],
                None,
                false,
            )
        });
        assert_matches!(result.as_ref().unwrap_err(), Error::Proxy { .. });
        txn.commit().unwrap();
        let txn = wallet.database().begin_transaction().unwrap();
        assert!(txn.iter_assets().unwrap().is_empty());
        assert!(txn.iter_colorings().unwrap().is_empty());
        assert_eq!(txn.iter_transfers().unwrap()[0].ack, None);
        assert_eq!(
            txn.iter_batch_transfers().unwrap()[0].status,
            TransferStatus::WaitingCounterparty
        );
        txn.commit().unwrap();
        assert_eq!(wallet.broadcasts.get(), 0);
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn existing_ack_prevents_refusal() {
        let (wallet, batch, transfer, mode) = fixture(Reply::Released, None);
        let path = wallet
            .get_receive_valid_consignment_path(&wallet.get_receive_consignment_path(&transfer));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"cached validation").unwrap();
        let txn = wallet.database().begin_transaction().unwrap();
        let result = txn.with_savepoint(|sp| {
            wallet.refuse_consignment(
                sp,
                &mode,
                &transfer,
                &[42; 32],
                &mut batch.clone().into(),
                false,
            )
        });
        assert_matches!(
            result.as_ref().unwrap_err(),
            Error::CannotRefuseAckedTransfer { .. }
        );
        txn.commit().unwrap();
        let txn = wallet.database().begin_transaction().unwrap();
        assert_eq!(
            txn.iter_batch_transfers().unwrap()[0].status,
            TransferStatus::WaitingCounterparty
        );
        txn.commit().unwrap();
        assert!(path.exists());
        assert_eq!(*wallet.ack_posts.borrow(), vec![false]);
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn expired_invoice_cannot_fail_receive_with_proxy_ack() {
        for targeted in [false, true] {
            let (mut wallet, batch, transfer, _) = fixture(Reply::Released, None);
            let path = wallet.get_receive_valid_consignment_path(
                &wallet.get_receive_consignment_path(&transfer),
            );
            fs::write(&path, b"cached validation").unwrap();
            let txn = wallet.database().begin_transaction().unwrap();
            let mut updated: DbBatchTransferActMod = batch.clone().into();
            updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 1));
            updated.txid = ActiveValue::Set(None);
            txn.update_batch_transfer(&mut updated).unwrap();
            let outcome = wallet
                .fail_transfers_impl(&txn, targeted.then_some(batch.idx), false, true)
                .unwrap();
            assert_eq!(outcome.cannot_fail, targeted);
            if !targeted {
                assert!(!outcome.transfers_changed);
            }
            txn.commit().unwrap();
            let txn = wallet.database().begin_transaction().unwrap();
            assert_eq!(
                txn.iter_batch_transfers().unwrap()[0].status,
                TransferStatus::WaitingCounterparty
            );
            assert_eq!(txn.iter_batch_transfers().unwrap()[0].txid, None);
            assert_eq!(txn.iter_asset_transfers().unwrap()[0].asset_id, None);
            assert!(txn.iter_assets().unwrap().is_empty());
            assert!(txn.iter_colorings().unwrap().is_empty());
            assert!(txn.iter_txos().unwrap().is_empty());
            txn.commit().unwrap();
            assert!(path.exists());
            assert_eq!(*wallet.ack_posts.borrow(), vec![false]);
        }
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn expired_acked_receive_cannot_be_failed_without_a_confirmed_conflict() {
        MOCK_CONFIRMATION_MARGIN.replace(Some(0));
        for (reply, deadline_passed) in [
            (Reply::Nacked, false),
            (Reply::Expired, false),
            (Reply::Failed, false),
            (Reply::Failed, true),
        ] {
            for targeted in [false, true] {
                let (mut wallet, batch, transfer, _) = fixture(reply, None);
                let txn = wallet.database().begin_transaction().unwrap();
                let mut updated: DbBatchTransferActMod = batch.clone().into();
                updated.status = ActiveValue::Set(TransferStatus::WaitingBroadcast);
                updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 1));
                updated.broadcast_deadline =
                    ActiveValue::Set(deadline_passed.then(|| now().unix_timestamp() - 1));
                txn.update_batch_transfer(&mut updated).unwrap();
                let mut updated_transfer: DbTransferActMod = transfer.into();
                updated_transfer.ack = ActiveValue::Set(Some(true));
                txn.update_transfer(&mut updated_transfer).unwrap();
                let outcome = wallet
                    .fail_transfers_impl(&txn, targeted.then_some(batch.idx), false, true)
                    .unwrap();
                assert_eq!(outcome.cannot_fail, targeted);
                if !targeted {
                    assert!(!outcome.transfers_changed);
                }
                txn.commit().unwrap();
                let txn = wallet.database().begin_transaction().unwrap();
                assert_eq!(
                    txn.iter_batch_transfers().unwrap()[0].status,
                    TransferStatus::WaitingBroadcast
                );
                txn.commit().unwrap();
                assert_eq!(*wallet.ack_posts.borrow(), vec![true]);

                wallet.confirmations.set(Some(0));
                *wallet.raw_tx.borrow_mut() = Ok(Some(transaction()));
                let refreshed = refresh_received(&mut wallet);
                assert_eq!(
                    refreshed.updated_status,
                    Some(TransferStatus::WaitingConfirmations)
                );
                assert!(refreshed.failure.is_none());
            }
        }
        MOCK_CONFIRMATION_MARGIN.replace(None);
        MOCK_RETENTION_GRACE.replace(None);
    }

    #[test]
    #[parallel]
    fn bulk_fail_preserves_outgoing_acks_after_broadcast_error() {
        let (mut wallet, batch, transfer, _) =
            fixture(Reply::Released, Some(BroadcastFailure::LowFee));
        let txn = wallet.database().begin_transaction().unwrap();
        let mut updated: DbBatchTransferActMod = batch.clone().into();
        updated.incoming = ActiveValue::Set(false);
        updated.expiration = ActiveValue::Set(Some(now().unix_timestamp() - 86400));
        txn.update_batch_transfer(&mut updated).unwrap();
        let mut recipient: DbTransferActMod = transfer.into();
        recipient.invoice_expiration = ActiveValue::Set(Some(now().unix_timestamp() + 86400));
        let recipient = txn.update_transfer(&mut recipient).unwrap();
        let mut second_recipient: DbTransferActMod = recipient.into();
        second_recipient.idx = ActiveValue::NotSet;
        second_recipient.proxy_transfer_id = ActiveValue::Set(Some(s!("second-transfer")));
        txn.set_transfer(second_recipient).unwrap();
        txn.commit().unwrap();

        let txn = wallet.database().begin_transaction().unwrap();
        assert!(
            txn.get_batch_transfer_transfers(batch.idx)
                .unwrap()
                .iter()
                .all(|t| t.ack.is_none())
        );
        let outcome = wallet.fail_transfers_impl(&txn, None, false, true).unwrap();
        assert!(!outcome.transfers_changed);
        assert!(!outcome.cannot_fail);
        txn.commit().unwrap();

        let txn = wallet.database().begin_transaction().unwrap();
        assert_eq!(
            txn.iter_batch_transfers().unwrap()[0].status,
            TransferStatus::WaitingCounterparty
        );
        let recipients = txn.get_batch_transfer_transfers(batch.idx).unwrap();
        assert_eq!(recipients.len(), 2);
        assert!(
            recipients
                .iter()
                .all(|t| t.ack == Some(true) && t.ack_signature.is_some())
        );
        txn.commit().unwrap();
        assert_eq!(wallet.broadcasts.get(), 1);
        MOCK_RETENTION_GRACE.replace(None);
    }
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn success() {
    initialize();

    let amount_1: u64 = 66;
    let amount_2: u64 = 33;

    let filter_counter_in = RefreshFilter {
        status: RefreshTransferStatus::WaitingCounterparty,
        incoming: true,
    };
    let filter_counter_out = RefreshFilter {
        status: RefreshTransferStatus::WaitingCounterparty,
        incoming: false,
    };
    let filter_confirm_in = RefreshFilter {
        status: RefreshTransferStatus::WaitingConfirmations,
        incoming: true,
    };
    let filter_confirm_out = RefreshFilter {
        status: RefreshTransferStatus::WaitingConfirmations,
        incoming: false,
    };

    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();

    // issue
    let asset_1 = party_1.issue_asset_nia(Some(&[AMOUNT, AMOUNT]));
    let asset_2 = party_2.issue_asset_nia(Some(&[AMOUNT * 2, AMOUNT * 2]));

    // per each wallet prepare:
    // - 1 WaitingCounterparty + 1 WaitingConfirmations ountgoing
    // - 1 WaitingCounterparty + 1 WaitingConfirmations incoming

    let _guard = stop_mining();

    // wallet 1 > wallet 2 WaitingConfirmations and vice versa
    let receive_data_2a = party_2.blind_receive();
    let recipient_map_1a = HashMap::from([(
        asset_1.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount_1),
            recipient_id: receive_data_2a.recipient_id.clone(),
            public_key: Some(receive_data_2a.public_key.clone()),
            expiration_timestamp: Some(receive_data_2a.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    // return false if no transfer has changed
    let bak_info_before = party_2.db_backup_info();
    assert!(!party_2.refresh_all());
    let bak_info_after = party_2.db_backup_info();
    assert_eq!(
        bak_info_after.last_operation_timestamp,
        bak_info_before.last_operation_timestamp
    );
    let txid_1a = party_1.send_retry(&recipient_map_1a);
    assert!(!txid_1a.is_empty());
    let receive_data_1a = party_1.blind_receive();
    let recipient_map_2a = HashMap::from([(
        asset_2.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount_2),
            recipient_id: receive_data_1a.recipient_id.clone(),
            public_key: Some(receive_data_1a.public_key.clone()),
            expiration_timestamp: Some(receive_data_1a.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_2a = party_2.send_retry(&recipient_map_2a);
    assert!(!txid_2a.is_empty());
    assert!(party_1.refresh_all());
    let bak_info_before = party_2.db_backup_info();
    assert!(party_2.refresh_all());
    let bak_info_after = party_2.db_backup_info();
    assert!(bak_info_after.last_operation_timestamp > bak_info_before.last_operation_timestamp);
    assert!(
        party_1
            .refresh_result(
                Some(&asset_1.asset_id),
                std::slice::from_ref(&filter_counter_out),
            )
            .unwrap()
            .transfers_changed()
    );
    // wallet 1 > 2, WaitingCounterparty and vice versa
    let receive_data_2b = party_2.blind_receive();
    let recipient_map_1b = HashMap::from([(
        asset_1.asset_id,
        vec![Recipient {
            assignment: Assignment::Fungible(amount_1),
            recipient_id: receive_data_2b.recipient_id.clone(),
            public_key: Some(receive_data_2b.public_key.clone()),
            expiration_timestamp: Some(receive_data_2b.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_1b = party_1.send_retry(&recipient_map_1b);
    assert!(!txid_1b.is_empty());
    // wallet 2 > 1, WaitingCounterparty
    let receive_data_1b = party_1.blind_receive();
    party_1.show_unspent_colorings("wallet 1 after blind 1b");
    let recipient_map_2b = HashMap::from([(
        asset_2.asset_id,
        vec![Recipient {
            assignment: Assignment::Fungible(amount_2),
            recipient_id: receive_data_1b.recipient_id.clone(),
            public_key: Some(receive_data_1b.public_key.clone()),
            expiration_timestamp: Some(receive_data_1b.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_2b = party_2.send_retry(&recipient_map_2b);
    assert!(!txid_2b.is_empty());
    party_2.show_unspent_colorings("wallet 2 after send 2b");
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));

    // refresh incoming WaitingCounterparty only (wallet 1)
    assert!(
        party_1
            .refresh_result(None, &[filter_counter_in])
            .unwrap()
            .transfers_changed()
    );
    party_1.show_unspent_colorings("wallet 1 after refresh incoming WaitingCounterparty");
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1b.recipient_id,
        TransferStatus::WaitingConfirmations
    ));

    // refresh outgoing WaitingCounterparty only (wallet 2)
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingCounterparty)
    );
    assert!(
        party_2
            .refresh_result(None, &[filter_counter_out])
            .unwrap()
            .transfers_changed()
    );
    party_2.show_unspent_colorings("wallet 2 after refresh outgoing WaitingCounterparty");
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingConfirmations)
    );
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));

    drop(_guard);
    mine(false);
    mine_tx(&txid_2a);
    mine_tx(&txid_2b);

    // refresh incoming WaitingConfirmations only (wallet 2)
    assert!(
        party_2
            .refresh_result(None, &[filter_confirm_in])
            .unwrap()
            .transfers_changed()
    );
    party_2.show_unspent_colorings("wallet 2 after refresh incoming WaitingConfirmations");
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingConfirmations)
    );
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2a.recipient_id,
        TransferStatus::Settled
    ));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));

    // refresh outgoing WaitingConfirmations only (wallet 1)
    assert!(
        party_1
            .refresh_result(None, &[filter_confirm_out])
            .unwrap()
            .transfers_changed()
    );
    party_1.show_unspent_colorings("wallet 1 after refresh outgoing WaitingConfirmations");
    assert!(party_1.check_test_transfer_status_sender(&txid_1a, TransferStatus::Settled));
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1b.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn fail() {
    initialize();

    // === offline tests

    let mut offline_party = {
        let wallet = get_test_wallet(true, None);
        party!(wallet, Online { id: 0 })
    };
    let result = offline_party
        .wallet
        .refresh(Online { id: 0 }, None, vec![], false);
    assert_matches!(result, Err(Error::Offline));

    // === online tests

    let mut party = get_funded_party!();

    // asset not found
    let result = party.refresh_result(Some("rgb1inexistent"), &[]);
    assert!(matches!(result, Err(Error::AssetNotFound { asset_id: _ })));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn nia_with_media() {
    initialize();

    let amount: u64 = 66;

    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();
    let mut party_3 = get_funded_party!();

    let fp = ["tests", "qrcode.png"].join(MAIN_SEPARATOR_STR);
    let fpath = std::path::Path::new(&fp);
    let file_bytes = std::fs::read(fp.clone()).unwrap();
    let digest = hash_bytes(&file_bytes[..]);
    let mime = FileFormat::from_file(fpath)
        .unwrap()
        .media_type()
        .to_string();
    let media_ty: &'static str = Box::leak(mime.clone().into_boxed_str());
    let media_type = MediaType::with(media_ty);
    let attachment = Attachment {
        ty: media_type,
        digest: Bytes32::try_from(digest.as_slice()).unwrap(),
    };
    println!("setting MOCK_CONTRACT_DATA");
    MOCK_CONTRACT_DATA.with_borrow_mut(|v| v.push(attachment.clone()));
    let asset = party_1.issue_asset_nia(None);
    let media = Media::from_attachment(&attachment, party_1.wallet.get_media_dir());
    party_1.wallet.copy_media_file(fp, &media).unwrap();
    let media_idx = party_1.db_get_or_insert_media(&media.get_digest(), &media.mime);
    let db_asset = party_1.db_asset(&asset.asset_id);
    let mut updated_asset: DbAssetActMod = db_asset.into();
    updated_asset.media_idx = ActiveValue::Set(Some(media_idx));
    party_1.db_update_asset(&mut updated_asset);

    let receive_data = party_2.blind_receive();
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
    let txid = party_1.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    party_2.wait_for_refresh(None);
    let assets_list = party_2.list_assets(&[]);
    assert!(assets_list.nia.unwrap()[0].media.is_some());
    party_1.wait_for_refresh(None);
    mine(false);
    party_2.wait_for_refresh(None);
    party_1.wait_for_refresh(None);

    let receive_data = party_3.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id,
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
    let txid = party_2.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    party_3.wait_for_refresh(None);
    let assets_list = party_3.list_assets(&[]);
    assert!(assets_list.nia.unwrap()[0].media.is_some());
    party_2.wait_for_refresh(None);
    mine(false);
    party_3.wait_for_refresh(None);
    party_2.wait_for_refresh(None);
    let rcv_transfer = party_3.get_test_transfer_recipient(&receive_data.recipient_id);
    let (rcv_transfer_data, _) = party_3.get_test_transfer_data(&rcv_transfer);
    let (transfer, _, _) = party_2.get_test_transfer_sender(&txid);
    let (transfer_data, _) = party_2.get_test_transfer_data(&transfer);
    assert_eq!(rcv_transfer_data.status, TransferStatus::Settled);
    assert_eq!(transfer_data.status, TransferStatus::Settled);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn nia_with_details() {
    initialize();

    let amount: u64 = 66;
    let details_str = "mocked details";

    // wallets
    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();
    let mut party_3 = get_funded_party!();

    // manually set the asset's details
    println!("setting MOCK_CONTRACT_DETAILS");
    MOCK_CONTRACT_DETAILS.replace(Some(details_str.to_string()));

    // issue
    let asset = party_1.issue_asset_nia(None);

    // check asset details have been set
    assert_eq!(asset.details, Some(details_str.to_string()));

    // send 1->2
    let receive_data = party_2.blind_receive();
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
    let txid = party_1.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    // settle transfer
    party_2.wait_for_refresh(None);
    party_1.wait_for_refresh(None);
    mine(false);
    party_2.wait_for_refresh(None);
    party_1.wait_for_refresh(None);

    // send 2->3
    let receive_data = party_3.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id,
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
    let txid = party_2.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    // settle transfer
    party_3.wait_for_refresh(None);
    party_2.wait_for_refresh(None);
    mine(false);
    party_3.wait_for_refresh(None);
    party_2.wait_for_refresh(None);
    let rcv_transfer = party_3.get_test_transfer_recipient(&receive_data.recipient_id);
    let (rcv_transfer_data, _) = party_3.get_test_transfer_data(&rcv_transfer);
    let (transfer, _, _) = party_2.get_test_transfer_sender(&txid);
    let (transfer_data, _) = party_2.get_test_transfer_data(&transfer);
    assert_eq!(rcv_transfer_data.status, TransferStatus::Settled);
    assert_eq!(transfer_data.status, TransferStatus::Settled);

    // check asset details on the final recipient
    let asset_list = party_3.list_assets(&[]);
    assert_eq!(
        asset_list.nia.unwrap()[0].details,
        Some(details_str.to_string())
    );
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn uda_with_media() {
    initialize();

    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();
    let mut party_3 = get_funded_party!();

    let fp = ["tests", "qrcode.png"].join(MAIN_SEPARATOR_STR);
    let fpath = std::path::Path::new(&fp);
    let file_bytes = std::fs::read(fp.clone()).unwrap();
    let digest = hash_bytes(&file_bytes[..]);
    let mime = FileFormat::from_file(fpath)
        .unwrap()
        .media_type()
        .to_string();
    let media_ty: &'static str = Box::leak(mime.clone().into_boxed_str());
    let media_type = MediaType::with(media_ty);
    let attachment = Attachment {
        ty: media_type,
        digest: Bytes32::try_from(digest.as_slice()).unwrap(),
    };
    println!("setting MOCK_CONTRACT_DATA");
    MOCK_CONTRACT_DATA.with_borrow_mut(|v| v.push(attachment.clone()));
    let asset = party_1.issue_asset_uda(None, Some(FILE_STR), vec![]);
    let media = Media::from_attachment(&attachment, party_1.wallet.get_media_dir());
    party_1.wallet.copy_media_file(fp, &media).unwrap();
    let media_idx = party_1.db_get_or_insert_media(&media.get_digest(), &media.mime);
    let mut updated_asset: DbAssetActMod = party_1.db_asset(&asset.asset_id).into();
    updated_asset.media_idx = ActiveValue::Set(Some(media_idx));
    party_1.db_update_asset(&mut updated_asset);

    let receive_data = party_2.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::NonFungible,
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party_1.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    party_2.wait_for_refresh(None);
    party_2.check_uda_medias(&file_bytes);
    party_1.wait_for_refresh(None);
    mine(false);
    party_2.wait_for_refresh(None);
    party_1.wait_for_refresh(None);

    let receive_data = party_3.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id,
        vec![Recipient {
            assignment: Assignment::NonFungible,
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party_2.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    party_3.wait_for_refresh(None);
    party_3.check_uda_medias(&file_bytes);
    party_2.wait_for_refresh(None);
    mine(false);
    party_3.wait_for_refresh(None);
    party_2.wait_for_refresh(None);
    let rcv_transfer = party_3.get_test_transfer_recipient(&receive_data.recipient_id);
    let (rcv_transfer_data, _) = party_3.get_test_transfer_data(&rcv_transfer);
    let (transfer, _, _) = party_2.get_test_transfer_sender(&txid);
    let (transfer_data, _) = party_2.get_test_transfer_data(&transfer);
    assert_eq!(rcv_transfer_data.status, TransferStatus::Settled);
    assert_eq!(transfer_data.status, TransferStatus::Settled);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn uda_with_preview_and_reserves() {
    initialize();

    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();
    let mut party_3 = get_funded_party!();

    let index_int = 7;
    let data = vec![1u8, 3u8, 9u8];
    let preview_ty = "text/plain";
    let preview = RgbEmbeddedMedia {
        ty: MediaType::with(preview_ty),
        data: Confined::try_from(data.clone()).unwrap(),
    };
    let proof = vec![2u8, 4u8, 6u8, 10u8];
    let reserves = RgbProofOfReserves {
        utxo: OutPoint::from_str(FAKE_OUTPOINT).unwrap(),
        proof: Confined::try_from(proof.clone()).unwrap(),
    };
    let token_data = TokenData {
        index: TokenIndex::from_inner(index_int),
        ticker: Some(Ticker::from(TICKER)),
        name: Some(Name::from(NAME)),
        details: Some(Details::from(DETAILS)),
        preview: Some(preview),
        media: None,
        attachments: Confined::try_from(BTreeMap::new()).unwrap(),
        reserves: Some(reserves),
    };
    println!("setting MOCK_TOKEN_DATA");
    MOCK_TOKEN_DATA.with_borrow_mut(|v| v.push(token_data.clone()));
    let asset = party_1.issue_asset_uda(Some(DETAILS), None, vec![]);

    let receive_data = party_2.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::NonFungible,
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party_1.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    party_2.wait_for_refresh(None);
    let assets_list = party_2.list_assets(&[]);
    assert!(
        assets_list.uda.unwrap()[0]
            .token
            .as_ref()
            .unwrap()
            .media
            .is_none()
    );
    party_1.wait_for_refresh(None);
    mine(false);
    party_2.wait_for_refresh(None);
    party_1.wait_for_refresh(None);

    let receive_data = party_3.blind_receive();
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::NonFungible,
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid = party_2.send_retry(&recipient_map);
    assert!(!txid.is_empty());

    party_3.wait_for_refresh(None);
    let assets_list = party_3.list_assets(&[]);
    let uda = assets_list.uda.unwrap();
    let token = uda[0].token.as_ref().unwrap();
    assert_eq!(token.index, index_int);
    assert_eq!(token.ticker, Some(TICKER.to_string()));
    assert_eq!(token.name, Some(NAME.to_string()));
    assert_eq!(token.details, Some(DETAILS.to_string()));
    assert!(token.embedded_media);
    assert!(token.media.is_none());
    assert_eq!(token.attachments, HashMap::new());
    assert!(token.reserves);
    party_2.wait_for_refresh(None);
    mine(false);
    party_3.wait_for_refresh(None);
    party_2.wait_for_refresh(None);
    let rcv_transfer = party_3.get_test_transfer_recipient(&receive_data.recipient_id);
    let (rcv_transfer_data, _) = party_3.get_test_transfer_data(&rcv_transfer);
    let (transfer, _, _) = party_2.get_test_transfer_sender(&txid);
    let (transfer_data, _) = party_2.get_test_transfer_data(&transfer);
    assert_eq!(rcv_transfer_data.status, TransferStatus::Settled);
    assert_eq!(transfer_data.status, TransferStatus::Settled);

    let uda_metadata = party_3.get_asset_metadata(&asset.asset_id);
    assert_eq!(uda_metadata.asset_schema, AssetSchema::Uda);
    assert_eq!(uda_metadata.initial_supply, 1);
    assert_eq!(uda_metadata.name, NAME.to_string());
    assert_eq!(uda_metadata.precision, PRECISION);
    assert_eq!(uda_metadata.ticker, Some(TICKER.to_string()));
    assert_eq!(uda_metadata.details, Some(DETAILS.to_string()));
    let token = uda_metadata.token.unwrap();
    let embedded_media = token.embedded_media.unwrap();
    assert_eq!(embedded_media.mime, preview_ty);
    assert_eq!(embedded_media.data, data);
    let reserves = token.reserves.unwrap();
    assert_eq!(reserves.utxo.to_string(), FAKE_OUTPOINT);
    assert_eq!(reserves.proof, proof);
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn skip_sync() {
    initialize();

    let amount_1: u64 = 66;
    let amount_2: u64 = 33;

    let filter_counter_in = RefreshFilter {
        status: RefreshTransferStatus::WaitingCounterparty,
        incoming: true,
    };
    let filter_counter_out = RefreshFilter {
        status: RefreshTransferStatus::WaitingCounterparty,
        incoming: false,
    };
    let filter_confirm_in = RefreshFilter {
        status: RefreshTransferStatus::WaitingConfirmations,
        incoming: true,
    };
    let filter_confirm_out = RefreshFilter {
        status: RefreshTransferStatus::WaitingConfirmations,
        incoming: false,
    };

    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();

    // issue
    let asset_1 = party_1.issue_asset_nia(Some(&[AMOUNT, AMOUNT]));
    let asset_2 = party_2.issue_asset_nia(Some(&[AMOUNT * 2, AMOUNT * 2]));

    // per each wallet prepare:
    // - 1 WaitingCounterparty + 1 WaitingConfirmations ountgoing
    // - 1 WaitingCounterparty + 1 WaitingConfirmations incoming

    let _guard = stop_mining();

    // wallet 1 > wallet 2 WaitingConfirmations and vice versa
    let receive_data_2a = party_2.blind_receive();
    let recipient_map_1a = HashMap::from([(
        asset_1.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount_1),
            recipient_id: receive_data_2a.recipient_id.clone(),
            public_key: Some(receive_data_2a.public_key.clone()),
            expiration_timestamp: Some(receive_data_2a.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    // refresh skipping sync > no transfer has changed so return false before and after syncing
    assert!(
        !party_2
            .wallet
            .refresh(party_2.online, None, vec![], true)
            .unwrap()
            .transfers_changed()
    );
    party_2
        .wallet
        .sync(
            party_2.online,
            SyncOptions {
                keychain: SyncKeychain::Colored,
                strategy: SyncStrategy::FastSync,
            },
        )
        .unwrap();
    assert!(
        !party_2
            .wallet
            .refresh(party_2.online, None, vec![], true)
            .unwrap()
            .transfers_changed()
    );
    let txid_1a = party_1.send_retry(&recipient_map_1a);
    assert!(!txid_1a.is_empty());
    let receive_data_1a = party_1.blind_receive();
    let recipient_map_2a = HashMap::from([(
        asset_2.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount_2),
            recipient_id: receive_data_1a.recipient_id.clone(),
            public_key: Some(receive_data_1a.public_key.clone()),
            expiration_timestamp: Some(receive_data_1a.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_2a = party_2.send_retry(&recipient_map_2a);
    assert!(!txid_2a.is_empty());
    // refresh skipping sync > transfers have changed so return true
    assert!(
        party_1
            .wallet
            .refresh(party_1.online, None, vec![], true)
            .unwrap()
            .transfers_changed()
    );
    assert!(
        party_2
            .wallet
            .refresh(party_2.online, None, vec![], true)
            .unwrap()
            .transfers_changed()
    );
    assert!(
        party_1
            .wallet
            .refresh(
                party_1.online,
                Some(asset_1.asset_id.to_string()),
                vec![filter_counter_out.clone()],
                true,
            )
            .unwrap()
            .transfers_changed()
    );

    // wallet 1 > 2, WaitingCounterparty and vice versa
    let receive_data_2b = party_2.blind_receive();
    let recipient_map_1b = HashMap::from([(
        asset_1.asset_id,
        vec![Recipient {
            assignment: Assignment::Fungible(amount_1),
            recipient_id: receive_data_2b.recipient_id.clone(),
            public_key: Some(receive_data_2b.public_key.clone()),
            expiration_timestamp: Some(receive_data_2b.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_1b = party_1.send_retry(&recipient_map_1b);
    assert!(!txid_1b.is_empty());
    // wallet 2 > 1, WaitingCounterparty
    let receive_data_1b = party_1.blind_receive();
    party_1.show_unspent_colorings("wallet 1 after blind 1b");
    let recipient_map_2b = HashMap::from([(
        asset_2.asset_id,
        vec![Recipient {
            assignment: Assignment::Fungible(amount_2),
            recipient_id: receive_data_1b.recipient_id.clone(),
            public_key: Some(receive_data_1b.public_key.clone()),
            expiration_timestamp: Some(receive_data_1b.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_2b = party_2.send_retry(&recipient_map_2b);
    assert!(!txid_2b.is_empty());
    party_2.show_unspent_colorings("wallet 2 after send 2b");
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));

    // refresh incoming WaitingCounterparty only (wallet 1), skipping sync
    assert!(
        party_1
            .wallet
            .refresh(party_1.online, None, vec![filter_counter_in], true)
            .unwrap()
            .transfers_changed()
    );
    party_1.show_unspent_colorings("wallet 1 after refresh incoming WaitingCounterparty");
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1b.recipient_id,
        TransferStatus::WaitingConfirmations
    ));

    // refresh outgoing WaitingCounterparty only (wallet 2), skipping sync
    assert!(
        party_2
            .wallet
            .refresh(party_2.online, None, vec![filter_counter_out], true)
            .unwrap()
            .transfers_changed()
    );
    party_2.show_unspent_colorings("wallet 2 after refresh outgoing WaitingCounterparty");
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingConfirmations)
    );
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));

    drop(_guard);
    mine(false);

    // refresh incoming WaitingConfirmations only (wallet 2), skipping sync
    assert!(
        party_2
            .wallet
            .refresh(party_2.online, None, vec![filter_confirm_in], true)
            .unwrap()
            .transfers_changed()
    );
    party_2.show_unspent_colorings("wallet 2 after refresh incoming WaitingConfirmations");
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2a, TransferStatus::WaitingConfirmations)
    );
    assert!(
        party_2.check_test_transfer_status_sender(&txid_2b, TransferStatus::WaitingConfirmations)
    );
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2a.recipient_id,
        TransferStatus::Settled
    ));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2b.recipient_id,
        TransferStatus::WaitingCounterparty
    ));

    // refresh outgoing WaitingConfirmations only (wallet 1), skipping sync
    assert!(
        party_1
            .wallet
            .refresh(party_1.online, None, vec![filter_confirm_out], true)
            .unwrap()
            .transfers_changed()
    );
    party_1.show_unspent_colorings("wallet 1 after refresh outgoing WaitingConfirmations");
    assert!(party_1.check_test_transfer_status_sender(&txid_1a, TransferStatus::Settled));
    assert!(
        party_1.check_test_transfer_status_sender(&txid_1b, TransferStatus::WaitingCounterparty)
    );
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1a.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
    assert!(party_1.check_test_transfer_status_recipient(
        &receive_data_1b.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn filter_with_waiting_safe_height() {
    initialize();

    let amount: u64 = 66;

    // wallets
    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();

    // issue
    let asset = party_1.issue_asset_nia(None);

    // 1st transfer: wallet 1 > wallet 2 (settle it to give txid_1 a single confirmation)
    let receive_data_1 = party_2.blind_receive();
    let recipient_map_1 = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data_1.recipient_id.clone(),
            public_key: Some(receive_data_1.public_key.clone()),
            expiration_timestamp: Some(receive_data_1.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_1 = party_1.send_retry(&recipient_map_1);
    assert!(!txid_1.is_empty());
    let _guard = stop_mining_when_alone();
    party_2.wait_for_refresh(None);
    party_1.wait_for_refresh(Some(&asset.asset_id));
    force_mine_no_resume_when_alone(false);
    party_2.wait_for_transfer_status_recipient(
        None,
        &receive_data_1.recipient_id,
        TransferStatus::Settled,
    );
    party_1.wait_for_refresh(Some(&asset.asset_id));

    // 2nd transfer: wallet 1 > wallet 2 with min_confirmations = 2
    // txid_1 has only one confirmation, so the transfer parks in WaitingSafeHeight
    let receive_data_2 = party_2
        .wallet
        .blind_receive(
            Some(party_2.online),
            None,
            Assignment::Any,
            (now().unix_timestamp() + DURATION_RCV_TRANSFER as i64) as u64,
            TRANSPORT_ENDPOINTS.clone(),
            2,
            None,
            None,
        )
        .unwrap();
    let recipient_map_2 = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data_2.recipient_id.clone(),
            public_key: Some(receive_data_2.public_key.clone()),
            expiration_timestamp: Some(receive_data_2.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: TRANSPORT_ENDPOINTS.clone(),
        }],
    )]);
    let txid_2 = party_1.send_retry(&recipient_map_2);
    assert!(!txid_2.is_empty());

    // transfer parks in WaitingSafeHeight because it contains unsafe history
    party_2.wait_for_refresh_raw(None, Some(&[receive_data_2.batch_transfer_idx]));
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2.recipient_id,
        TransferStatus::WaitingSafeHeight
    ));

    // refreshing with a non-empty filter must not panic on the WaitingSafeHeight transfer;
    // the transfer doesn't match the filter, so it's skipped and nothing changes
    let filter = RefreshFilter {
        status: RefreshTransferStatus::WaitingCounterparty,
        incoming: true,
    };
    let refresh_res = party_2.refresh_result(None, &[filter]);
    assert!(!refresh_res.unwrap().transfers_changed());

    // refreshing with a non-empty filter that includes WaitingSafeHeight must not panic;
    // the transfer matches the filter, so it's refreshed but status remains the same because we didn't mine
    let filter = RefreshFilter {
        status: RefreshTransferStatus::WaitingSafeHeight,
        incoming: true,
    };
    let refresh_res = party_2.refresh_result(None, std::slice::from_ref(&filter));
    assert!(!refresh_res.unwrap().transfers_changed());

    // mine a block so the transfer reaches safe height
    force_mine_no_resume_when_alone(false);
    let refresh_res = party_2.refresh_result(None, &[filter]);
    assert!(refresh_res.unwrap().transfers_changed());
    assert!(party_2.check_test_transfer_status_recipient(
        &receive_data_2.recipient_id,
        TransferStatus::WaitingConfirmations
    ));
}

#[cfg(feature = "electrum")]
#[test]
#[parallel]
fn ack_failure_no_duplicate_colorings() {
    initialize();

    let amount: u64 = 66;
    let refreshes = 3;

    let mut party_1 = get_funded_party!();
    let mut party_2 = get_funded_party!();

    // issue
    let asset = party_1.issue_asset_nia(Some(&[AMOUNT]));

    let fail_ack = Arc::new(AtomicBool::new(true));
    let (server, _mock, consignment_gets) = failing_ack_proxy(Arc::clone(&fail_ack));
    let failing_ack_endpoints = vec![format!("rpc://{}/json-rpc", server.host_with_port())];

    // send
    let receive_data = party_2.blind_receive_with_endpoints(None, failing_ack_endpoints.clone());
    let recipient_map = HashMap::from([(
        asset.asset_id.clone(),
        vec![Recipient {
            assignment: Assignment::Fungible(amount),
            recipient_id: receive_data.recipient_id.clone(),
            public_key: Some(receive_data.public_key.clone()),
            expiration_timestamp: Some(receive_data.expiration_timestamp),
            encryption: Encryption::Optional,
            witness_data: None,
            transport_endpoints: failing_ack_endpoints.clone(),
        }],
    )]);
    // the ACK is posted to the sender proxy
    let txid = party_1
        .wallet
        .send(
            party_1.online,
            recipient_map,
            false,
            FEE_RATE,
            MIN_CONFIRMATIONS,
            default_send_expiration(),
            Some(failing_ack_endpoints[0].clone()),
        )
        .unwrap()
        .txid;
    assert!(!txid.is_empty());

    // each refresh validates the consignment and then fails to ACK it, rolling back its changes
    for _ in 0..refreshes {
        let refresh_res = party_2.refresh_result(None, &[]).unwrap();
        let refreshed = refresh_res.get(&receive_data.batch_transfer_idx).unwrap();
        assert!(refreshed.updated_status.is_none());
        assert_matches!(refreshed.failure, Some(Error::Proxy { .. }));
        assert!(party_2.check_test_transfer_status_recipient(
            &receive_data.recipient_id,
            TransferStatus::WaitingCounterparty
        ));
    }

    // the consignment is downloaded once and then reused, even if the failed refreshes rolled
    // back the record of which transport endpoint it came from
    assert_eq!(consignment_gets.load(Ordering::Relaxed), 1);

    // nothing from the failed refreshes is left behind
    assert!(party_2.db_colorings().is_empty());
    assert_matches!(
        party_2.get_asset_balance_result(&asset.asset_id),
        Err(Error::AssetNotFound { .. })
    );

    // once the ACK goes through the transfer completes (a single recipient's ACK releases the TX,
    // which the recipient broadcasts) and the amount is counted only once
    fail_ack.store(false, Ordering::Relaxed);
    let refresh_res = party_2.refresh_result(None, &[]).unwrap();
    let refreshed = refresh_res.get(&receive_data.batch_transfer_idx).unwrap();
    assert!(refreshed.failure.is_none());
    assert_eq!(
        refreshed.updated_status,
        Some(TransferStatus::WaitingConfirmations)
    );
    assert_eq!(consignment_gets.load(Ordering::Relaxed), 1);
    assert_eq!(
        party_2.get_asset_balance(&asset.asset_id),
        Balance {
            settled: 0,
            future: amount,
            spendable: 0,
        }
    );
}
