// PEMKeyPair.cj — 自动翻译
// 源: org.bouncycastle.openssl.PEMKeyPair
// 模块: bouncycastle::openssl

use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::SubjectPublicKeyInfo

class PEMKeyPair {

    public func getPrivateKeyInfo(): PrivateKeyInfo {
    return privateKeyInfo
    }

    public func getPublicKeyInfo(): SubjectPublicKeyInfo {
    return publicKeyInfo
    }

}