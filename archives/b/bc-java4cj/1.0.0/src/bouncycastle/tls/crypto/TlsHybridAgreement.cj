// TlsHybridAgreement.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.TlsHybridAgreement
// 模块: bouncycastle::tls::crypto

use bouncycastle::util::Arrays
use std::io

class TlsHybridAgreement {

    public func generateEphemeral(): Array<Int8> {
    let firstEphemeral: Array<Int8> = firstAgreement.generateEphemeral()
    let secondEphemeral: Array<Int8> = secondAgreement.generateEphemeral()
    return Arrays.concatenate(firstEphemeral, secondEphemeral)
    }

    public func receivePeerValue(peerValue: Array<Int8>) {
    if (peerValue.size < peerValueSplit)        {
            throw new IllegalArgumentException("'peerValue' is too short") {
    }
    this.firstAgreement.receivePeerValue(Arrays.copyOfRange(peerValue, 0, peerValueSplit))
    this.secondAgreement.receivePeerValue(Arrays.copyOfRange(peerValue, peerValueSplit, peerValue.size))
    }

    public func calculateSecret(): TlsSecret {
    let firstSecret: TlsSecret = firstAgreement.calculateSecret()
    let secondSecret: TlsSecret = secondAgreement.calculateSecret()
    return crypto.createHybridSecret(firstSecret, secondSecret)
    }

}