// KeyStore.cj — 自动翻译
// 源: java.security.KeyStore
// 模块: java::security

use std::collection
use std::io
use std::security

class KeyStore {

    public func aliases(): Enumeration {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineAliases()
    }

    public func containsAlias(alias: String): Bool {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineContainsAlias(alias)
    }

    public func deleteEntry(alias: String) {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    keyStoreSpi.engineDeleteEntry(alias)
    }

    public func getCertificate(alias: String): Certificate {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineGetCertificate(alias)
    }

    public func getCertificateAlias(cert: Certificate): String {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineGetCertificateAlias(cert)
    }

    public func getCertificateChain(alias: String): Array<Certificate> {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineGetCertificateChain(alias)
    }

    public func getCreationDate(alias: String): Date {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineGetCreationDate(alias)
    }

    static public func getDefaultType(): String {
    return "JKS"
    }

    static public func getInstance(type: String): KeyStore {
    try        {
            SecurityUtil.Implementation  imp = SecurityUtil.getImplementation("KeyStore", type, null);

            if (imp != null)
            {
                return new KeyStore((KeyStoreSpi)imp.getEngine(), imp.getProvider(), type);
            }

            throw new KeyStoreException("can't find type " + type);
        }
    catch (NoSuchProviderException e)        {
            throw new KeyStoreException(type + " not found");
        }
    }

    public func getKey(alias: String, password: Array<Rune>): Key {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineGetKey(alias, password)
    }

    public func getProvider(): Provider {
    return provider
    }

    public func getType(): String {
    return type
    }

    public func isCertificateEntry(alias: String): Bool {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineIsCertificateEntry(alias)
    }

    public func isKeyEntry(alias: String): Bool {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineIsKeyEntry(alias)
    }

    public func load(stream: InputStream, password: Array<Rune>) {
    keyStoreSpi.engineLoad(stream, password)
    initialised = true
    }

    public func setCertificateEntry(alias: String, cert: Certificate) {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    keyStoreSpi.engineSetCertificateEntry(alias, cert)
    }

    public func setKeyEntry(alias: String, key: Key, password: Array<Rune>, chain: Array<Certificate>) {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    keyStoreSpi.engineSetKeyEntry(alias, key, password, chain)
    }

    public func size(): Int64 {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    return keyStoreSpi.engineSize()
    }

    public func store(stream: OutputStream, password: Array<Rune>) {
    if (!initialised )            throw new KeyStoreException("KeyStore not initialised.") {
    }
    keyStoreSpi.engineStore(stream, password)
    }

}