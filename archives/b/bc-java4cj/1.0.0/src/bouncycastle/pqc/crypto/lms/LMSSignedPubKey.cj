// LMSSignedPubKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMSSignedPubKey
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Encodable
use std::io

class LMSSignedPubKey {

    public func getSignature(): LMSSignature {
    return signature
    }

    public func getPublicKey(): LMSPublicKeyParameters {
    return publicKey
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: LMSSignedPubKey = (o as LMSSignedPubKey)
    if ((if(signature != null) { !signature == that.signature } else { that.signature != null })) {
        return false
    }
    return (if(publicKey != null) { publicKey == that.publicKey } else { that.publicKey == null })
    }

    public func hashCode(): Int64 {
    let result: Int64 = (if(signature != null) { signature.hash() } else { 0 })
    (if(result = 31 * result + (publicKey != null) { publicKey.hash() } else { 0) })
    return result
    }

    public func getEncoded(): Array<Int8> {
    return Composer.compose()            .bytes(signature.getEncoded())            .bytes(publicKey.getEncoded())            .build()
    }

}