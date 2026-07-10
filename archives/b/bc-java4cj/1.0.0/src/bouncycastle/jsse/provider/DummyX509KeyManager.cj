// DummyX509KeyManager.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.DummyX509KeyManager
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCX509ExtendedKeyManager
use bouncycastle::jsse::BCX509Key
use std::net
use std::security

class DummyX509KeyManager {

    public func chooseClientAlias(keyType: Array<String>, issuers: Array<Principal>, socket: Socket): String {
    return null
    }

    public func chooseServerAlias(keyType: String, issuers: Array<Principal>, socket: Socket): String {
    return null
    }

    public func getCertificateChain(alias: String): Array<X509Certificate> {
    return null
    }

    public func getClientAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return null
    }

    public func getPrivateKey(alias: String): PrivateKey {
    return null
    }

    public func getServerAliases(keyType: String, issuers: Array<Principal>): Array<String> {
    return null
    }

    public func getKeyBC(keyType: String, alias: String): BCX509Key {
    return null
    }

}