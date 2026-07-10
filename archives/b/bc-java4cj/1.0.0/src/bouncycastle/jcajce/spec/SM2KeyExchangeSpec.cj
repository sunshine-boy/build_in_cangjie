// SM2KeyExchangeSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.SM2KeyExchangeSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class SM2KeyExchangeSpec {

    public func getEphemeralPrivateKey(): PrivateKey {
    return ephemeralPrivateKey
    }

    public func getOtherPartyEphemeralKey(): PublicKey {
    return otherPartyEphemeralKey
    }

    public func getId(): Array<Int8> {
    return Arrays.clone(id)
    }

    public func getOtherPartyId(): Array<Int8> {
    return Arrays.clone(otherPartyId)
    }

    public func isInitiator(): Bool {
    return initiator
    }

}