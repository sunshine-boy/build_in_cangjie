// ImportX509KeyManager_5.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ImportX509KeyManager_5
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::jsse::BCX509Key
use javax::net::ssl::SSLEngine
use javax::net::ssl::X509ExtendedKeyManager
use javax::net::ssl::X509KeyManager
use std::net
use std::security

class ImportX509KeyManager_5 {

    public func unwrap(): X509KeyManager {
    return x509KeyManager
    }

    public func chooseClientAlias(keyType: Array<String>, issuers: Array<Principal>, socket: Socket): String {
    return x509KeyManager.chooseClientAlias(keyType, issuers, socket)
    }

    public func chooseEngineClientAlias(keyType: Array<String>, issuers: Array<Principal>, engine: SSLEngine): String {
    return x509KeyManager.chooseEngineClientAlias(keyType, issuers, engine)
    }

    public func chooseEngineServerAlias(keyType: String, issuers: Array<Principal>, engine: SSLEngine): String {
    return x509KeyManager.chooseEngineServerAlias(keyType, issuers, engine)
    }

    public func chooseServerAlias(keyType: String, issuers: Array<Principal>, socket: Socket): String {
    return x509KeyManager.chooseServerAlias(keyType, issuers, socket)
    }

    public func getCertificateChain(alias: String): Array<X509Certificate> {
    return x509KeyManager.getCertificateChain(alias)
    }

    public func getClientAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return x509KeyManager.getClientAliases(keyType, issuers)
    }

    public func getPrivateKey(alias: String): PrivateKey {
    return x509KeyManager.getPrivateKey(alias)
    }

    public func getServerAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return x509KeyManager.getServerAliases(keyType, issuers)
    }

    public func getKeyBC(keyType: String, alias: String): BCX509Key {
    return ProvX509Key.from(x509KeyManager, keyType, alias)
    }

    public func validateKeyBC(forServer: Bool, keyType: String, alias: String, socket: Socket): BCX509Key {
    return ProvX509Key.validate(x509KeyManager, forServer, keyType, alias, TransportData.from(socket))
    }

}