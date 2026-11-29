## Transfer state diagrams
These diagrams show the states traversed by an asset transfer and their
relationships.

For the possible states a transfer can be in, please see the [`TransferStatus`
enum].

Issuance is not covered here, as it is created in status `Settled` right away
and doesn't go through any state change.

### Sender
From the sender's perspective, the main differences in flow are due to the
transfer being a default or a donation one and, in the default mode, due to the
confirmation from the receiver.

![sender](http://www.plantuml.com/plantuml/proxy?src=https://raw.githubusercontent.com/RGB-Tools/rgb-lib/master/docs/UML/transfer_states_sender.puml)

### Receiver
From the receiver's perspective, the main difference in flow is due to the
transfer consignment being successfully validated or not.

After acceptance, `WaitingBroadcast` means the wallet is still waiting for the
transaction. `WaitingConfirmations` means the wallet holds the signed transaction
or has observed it on-chain. Broadcast failures are retried without undoing
acceptance. Once ACKed, a receive is kept pending until its TX confirms or
a conflicting spend confirms, even before the TX is obtained or observed.
Expiry alone cannot cancel it. This deliberately differs from the time-based
cancellation rule described in v1.0-changes-spec.md section 6.4.

This can leave an ACKed receiver pending indefinitely when another batch recipient
never ACKs or NACKs and the sender fails its operation without confirming a
conflicting spend. The receiver retains its UTXO reservation and pending balance;
`fail_transfers` does not force cancellation.

The same policy applies when upgrading with an accepted receive from the previous
proxy protocol: an ACKed legacy receive in `WaitingBroadcast` no longer fails solely
because its invoice expired.

![receiver](http://www.plantuml.com/plantuml/proxy?src=https://raw.githubusercontent.com/RGB-Tools/rgb-lib/master/docs/UML/transfer_states_receiver.puml)


[`TransferStatus` enum]: https://docs.rs/rgb-lib/latest/rgb_lib/enum.TransferStatus.html
