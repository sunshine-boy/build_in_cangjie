// ProvX509Key.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.ProvX509Key
// 模块: bouncycastle::jsse::provider

use bouncycastle::jsse::BCX509Key
use bouncycastle::tls::TlsUtils
use javax::net::ssl::X509KeyManager
use std::collection
use std::security

class ProvX509Key {

    static public func getCertificateChain(x509KeyManager: X509KeyManager, alias: String): Array<X509Certificate> {
    let certificateChain: Array<X509Certificate> = x509KeyManager.getCertificateChain(alias)
    if (TlsUtils.isNullOrEmpty(certificateChain))        {
            LOG.finer("Rejecting alias '" + alias + "': no certificate chain") {
        ;
            return null
    }
    certificateChain = certificateChain.clone()
    if (JsseUtils.containsNull(certificateChain))        {
            LOG.finer("Rejecting alias '" + alias + "': invalid certificate chain") {
        ;
            return null
    }
    return certificateChain
    }

    static public func getPrivateKey(x509KeyManager: X509KeyManager, alias: String): PrivateKey {
    let privateKey: PrivateKey = x509KeyManager.getPrivateKey(alias)
    if (null == privateKey)        {
            LOG.finer("Rejecting alias '" + alias + "': no private key") {
        ;
            return null
    }
    return privateKey
    }

    public func getKeyType(): String {
    return keyType
    }

}