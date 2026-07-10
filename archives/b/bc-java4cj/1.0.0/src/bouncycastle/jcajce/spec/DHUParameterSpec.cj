// DHUParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.DHUParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::util::Arrays
use std::security

class DHUParameterSpec {

    public func getEphemeralPrivateKey(): PrivateKey {
    return ephemeralPrivateKey
    }

    public func getEphemeralPublicKey(): PublicKey {
    return ephemeralPublicKey
    }

    public func getOtherPartyEphemeralKey(): PublicKey {
    return otherPartyEphemeralKey
    }

    public func getUserKeyingMaterial(): Array<Int8> {
    return Arrays.clone(userKeyingMaterial)
    }

}