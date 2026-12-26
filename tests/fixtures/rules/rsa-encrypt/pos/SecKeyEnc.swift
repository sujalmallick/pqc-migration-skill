import Security

func encrypt(_ key: SecKey, _ data: CFData) -> CFData? {
    var error: Unmanaged<CFError>?
    return SecKeyCreateEncryptedData(key, .rsaEncryptionOAEPSHA256, data, &error)
}
