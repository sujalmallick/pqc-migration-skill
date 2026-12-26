import TrustKit

let config: [String: Any] = [
    kTSKPinnedDomains: ["api.example.com": [kTSKPublicKeyHashes: ["AAAA"]]]
]
TrustKit.initSharedInstance(withConfiguration: config)
