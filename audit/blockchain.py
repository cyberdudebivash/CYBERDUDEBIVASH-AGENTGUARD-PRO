# audit/blockchain.py
# Copyright © 2026 Bivash Kumar (CyberdudeBivash). All rights reserved.

from web3 import Web3
import hashlib
import json

class BlockchainAuditor:
    def __init__(self, w3):
        self.w3 = w3
        # Deploy simple contract in prod; ABI example
        self.contract_address = "0x..."  # Deployed AuditContract
        self.abi = [...]  # ABI for logAudit/queryAudit

    def log_event(self, event_data):
        hash_val = hashlib.sha256(event_data.encode()).hexdigest()
        tx = self.w3.eth.contract(address=self.contract_address, abi=self.abi).functions.logAudit(hash_val, event_data).build_transaction({
            'from': self.w3.eth.default_account,
            'gas': 200000,
            'gasPrice': self.w3.to_wei('20', 'gwei')
        })
        signed_tx = self.w3.eth.account.sign_transaction(tx, private_key="your_private_key")
        tx_hash = self.w3.eth.send_raw_transaction(signed_tx.rawTransaction)
        return self.w3.eth.wait_for_transaction_receipt(tx_hash)

    def query_audit(self, key):
        return self.w3.eth.contract(address=self.contract_address, abi=self.abi).functions.queryAudit(key).call()