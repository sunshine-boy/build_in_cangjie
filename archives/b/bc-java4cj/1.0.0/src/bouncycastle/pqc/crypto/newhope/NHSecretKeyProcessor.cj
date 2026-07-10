// NHSecretKeyProcessor.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.newhope.NHSecretKeyProcessor
// 模块: bouncycastle::pqc::crypto::newhope

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::KeyGenerationParameters
use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::pqc::crypto::ExchangePair
use bouncycastle::util::Arrays
use std::security

class NHSecretKeyProcessor {

    public func withSharedInfo(sharedInfo: Array<Int8>): PartyUBuilder {
    this.sharedInfo = Arrays.clone(sharedInfo)
    return this
    }

    public func getPartA(): Array<Int8> {
    return ((NHPublicKeyParameters)aKp.getPublic()).getPubData()
    }

    public func build(partB: Array<Int8>): NHSecretKeyProcessor {
    if (used)            {
                throw new IllegalStateException("builder already used") {
    }
    used = true
    return new NHSecretKeyProcessor(agreement.calculateAgreement(new NHPublicKeyParameters(partB)), sharedInfo)
    }

    public func getPartB(partUContribution: Array<Int8>): Array<Int8> {
    let exchGen: NHExchangePairGenerator = NHExchangePairGenerator(random)
    let bEp: ExchangePair = exchGen.generateExchange(new NHPublicKeyParameters(partUContribution))
    sharedSecret = bEp.getSharedValue()
    return ((NHPublicKeyParameters)bEp.getPublicKey()).getPubData()
    }

    public func processKey(initialKey: Array<Int8>): Array<Int8> {
    let xorBytes: Array<Int8> = Array<Int8>(initialKey.size)
    xof.doFinal(xorBytes, 0, xorBytes.size)
    xor(initialKey, xorBytes)
    xorBytes.fill((byte)0)
    return initialKey
    }

    static public func xor(a: Array<Int8>, b: Array<Int8>) {
    var i = 0
    while (i != a.size) {
        a[i] ^= b[i]
        i++
    }
    }

}