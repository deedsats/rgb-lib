//! Single-signature cancellation of a send whose signed transaction may have escaped.

use super::online::SIGNED_TX_FILE;
use super::*;

impl Wallet {
    /// Cancel an outgoing transfer, signing and broadcasting the cancellation if needed.
    ///
    /// Returns its transaction ID, or `None` if the sender proxy revoked the original.
    /// Requires private keys. See [`Self::cancel_transfer_begin`] for eligibility and fees.
    pub fn cancel_transfer(
        &mut self,
        online: Online,
        batch_transfer_idx: i32,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<Option<String>, Error> {
        self.check_xprv()?;
        // Persist the link and reservations before broadcasting, even if a crash or network
        // error prevents end from committing. Refresh can then recognize either transaction.
        let Some(psbt) =
            self.cancel_transfer_begin(online, batch_transfer_idx, fee_rate, skip_sync)?
        else {
            return Ok(None);
        };
        let signed = self.sign_psbt(psbt, None)?;
        self.cancel_transfer_end(online, signed, true).map(Some)
    }

    /// Prepare a conflicting transaction for a send that [`Self::fail_transfers`] cannot fail.
    ///
    /// Applies to proxy sends waiting for the counterparty, including a send whose
    /// [`Self::send_end`] was interrupted after signing. The original is completed if already
    /// on chain (including the mempool), and cancellation is refused. A second cancellation
    /// is also refused while one is pending.
    ///
    /// Returns `None` when the proxy revokes the signed transaction and the send is failed
    /// immediately. Otherwise returns the unsigned PSBT to sign for [`Self::cancel_transfer_end`].
    /// The fee rate is in sat/vB. Set `skip_sync` to skip syncing the colored keychain.
    pub fn cancel_transfer_begin(
        &mut self,
        online: Online,
        batch_transfer_idx: i32,
        fee_rate: u64,
        skip_sync: bool,
    ) -> Result<Option<String>, Error> {
        self.check_online(online)?;
        let txn = self.database().begin_transaction()?;
        self.sync_if_requested(&txn, Some(online), skip_sync, KeychainKind::External)?;
        let data = txn.get_db_data(false)?;
        let original = txn.get_batch_transfer_or_fail(batch_transfer_idx, &data.batch_transfers)?;
        if !self.may_have_released_tx(&original)? || txn.get_cancel(original.idx)?.is_some() {
            return Err(Error::CannotCancelBatchTransfer);
        }
        let result = if self
            .complete_batch_if_tx_on_chain(&txn, &original)?
            .is_some()
        {
            // Commit the progress before returning the refusal.
            Err(Error::CannotCancelBatchTransfer)
        } else {
            match self.clean_sender_ack(&txn, &original, &data) {
                Ok(CleanAckOutcome::Revoked) => {
                    self.fail_batch_transfer(&txn, &original)?;
                    Ok(None)
                }
                Err(e @ (Error::Database { .. } | Error::Internal { .. })) => return Err(e),
                outcome => {
                    if let Err(e) = outcome {
                        warn!(
                            self.logger(),
                            "Cannot revoke signed transaction, preparing a cancel: {e}"
                        );
                    }
                    let psbt = self.prepare_cancel(&txn, &original, data.txos, fee_rate)?;
                    Ok(Some(psbt.to_string()))
                }
            }
        };
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        result
    }

    /// Broadcast the signed PSBT from [`Self::cancel_transfer_begin`] and return its TXID.
    ///
    /// The original remains pending and its inputs stay reserved until [`Self::refresh`]
    /// finds the original on chain or sees the cancellation confirm. Set `skip_sync` to
    /// skip syncing the colored keychain.
    pub fn cancel_transfer_end(
        &mut self,
        online: Online,
        signed_psbt: String,
        skip_sync: bool,
    ) -> Result<String, Error> {
        self.check_online(online)?;
        let psbt = Psbt::from_str(&signed_psbt)?;
        let txid = psbt.unsigned_tx.compute_txid().to_string();
        let txn = self.database().begin_transaction()?;
        let cancel = txn
            .get_batch_transfers_by_txid(&txid)?
            .into_iter()
            .find(|b| !b.incoming)
            .ok_or_else(|| Error::UnknownTransfer { txid: txid.clone() })?;
        let idx = cancel
            .cancel_for_idx
            .ok_or_else(|| Error::WrongOperation { txid: txid.clone() })?;
        if !cancel.status.initiated() {
            return Err(Error::CannotEndTransfer { txid });
        }
        let original = txn
            .get_batch_transfer(idx)?
            .ok_or(Error::BatchTransferNotFound { idx })?;
        self.sync_if_requested(&txn, Some(online), skip_sync, KeychainKind::External)?;
        if self
            .complete_batch_if_tx_on_chain(&txn, &original)?
            .is_some()
        {
            self.update_backup_info(&txn, false)?;
            self.persist_and_commit(txn)?;
            return Err(Error::CannotCancelBatchTransfer);
        }

        let tx = psbt.extract_tx().map_err(InternalError::from)?;
        if tx.compute_txid().to_string() != txid || tx.input.iter().any(|i| i.witness.is_empty()) {
            return Err(Error::InvalidPsbt {
                details: s!("expected a finalized cancellation PSBT"),
            });
        }
        atomic_write(
            &self.get_transfer_dir(&txid).join(SIGNED_TX_FILE),
            hex::encode(bdk_wallet::bitcoin::consensus::serialize(&tx)).as_bytes(),
        )?;
        let tx = self.broadcast_tx(tx)?;
        self.record_broadcast(&txn, &tx)?;
        let mut updated: DbBatchTransferActMod = cancel.into();
        updated.status = ActiveValue::Set(TransferStatus::WaitingConfirmations);
        txn.update_batch_transfer(&mut updated)?;
        self.update_backup_info(&txn, false)?;
        self.persist_and_commit(txn)?;
        Ok(txid)
    }

    fn prepare_cancel(
        &mut self,
        txn: &DbTxn,
        original: &DbBatchTransfer,
        txos: Vec<DbTxo>,
        fee_rate: u64,
    ) -> Result<Psbt, Error> {
        let txid = original
            .txid
            .as_deref()
            .ok_or(Error::CannotCancelBatchTransfer)?;
        let tx = self.get_signed_tx(&self.get_transfer_dir(txid))?;
        if tx.compute_txid().to_string() != txid {
            return Err(Error::CannotCancelBatchTransfer);
        }
        let (rate, unspents, available, mut stock) = self.get_transfer_begin_data(txn, fee_rate)?;

        // Spend the largest original input first, then the rest in decreasing value.
        // Only after exhausting them may we add free, allocation-free colored UTXOs.
        let inputs: HashSet<Outpoint> = tx
            .input
            .into_iter()
            .map(|i| i.previous_output.into())
            .collect();
        let rank = |txo: DbTxo| -> Result<_, InternalError> {
            let amount = txo.btc_amount.parse::<u64>()?;
            Ok((std::cmp::Reverse(amount), BdkOutPoint::from(txo)))
        };
        let mut originals = txos
            .into_iter()
            .filter(|t| !t.spent && inputs.contains(&t.outpoint()))
            .map(rank)
            .collect::<Result<Vec<_>, _>>()?;
        if originals.is_empty() || originals.len() != inputs.len() {
            return Err(Error::CannotCancelBatchTransfer);
        }
        let mut free = self
            .get_available_allocations(available, &[], Some(0))?
            .into_iter()
            .map(|u| rank(u.utxo))
            .collect::<Result<Vec<_>, _>>()?;
        originals.sort_unstable();
        free.sort_unstable();
        let mut candidates = originals.into_iter().chain(free);
        let mut selected = HashSet::new();
        let (mut psbt, change) = loop {
            let (_, input) = candidates
                .next()
                .ok_or(Error::InsufficientAllocationSlots)?;
            selected.insert(input);
            match self.prepare_psbt(selected.clone(), &[], rate) {
                Ok((psbt, Some(change))) => break (psbt, change),
                // BDK can omit a dust change output. A cancel must always pay the wallet.
                Ok((_, None)) | Err(Error::InsufficientBitcoins { .. }) => continue,
                Err(e) => return Err(e),
            }
        };

        // A fee input can be the largest input. With no allocations there is no RGB
        // bundle (a fascia requires at least one), so commit only to fresh entropy.
        if stock.assignments_by_contract(selected)?.is_empty() {
            let entropy: u64 = rand::rng().random();
            psbt.unsigned_tx.output[0].script_pubkey =
                ScriptBuf::new_op_return(sha256_digest(&entropy.to_le_bytes()));
            let info = InfoBatchTransfer {
                btc_change: Some(change),
                extra_allocations: HashMap::new(),
                donation: false,
                min_confirmations: 1,
                expiration_timestamp: None,
                created_at: now().unix_timestamp(),
                entropy,
                transfers: BTreeMap::new(),
                sender_transport_endpoint: None,
                operation_secret_key: None,
            };
            self.save_transfer_begin(txn, &psbt, &info, None, Some(original.idx))?;
        } else {
            // No main transition or recipients. The send builder moves every allocation
            // on the selected inputs using its schema's default change transition.
            psbt.unsigned_tx.output[0].script_pubkey = ScriptBuf::new_op_return([]);
            let PrepareRgbPsbtResult::Success(data) = self.prepare_rgb_psbt(
                txn,
                &mut psbt,
                &mut BTreeMap::new(),
                false,
                unspents,
                &mut stock,
                1,
                None,
                Some(change),
                None,
                None,
                &mut HashSet::new(),
                &mut HashMap::new(),
            )?
            else {
                // Only a main transition can request a retry for rejected assignments.
                return Err(InternalError::Unexpected.into());
            };
            self.save_transfer_begin(
                txn,
                &psbt,
                &data.info_batch_transfer,
                Some(&data.fascia),
                Some(original.idx),
            )?;
        }
        Ok(psbt)
    }
}
