// KEMExtractSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.KEMExtractSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::util::Arrays
use std::security

class KEMExtractSpec {

    public func withNoKdf(): Builder {
    this.kdfAlgorithm = null
    return this
    }

    public func withKdfAlgorithm(kdfAlgorithm: AlgorithmIdentifier): Builder {
    this.kdfAlgorithm = kdfAlgorithm
    return this
    }

    public func withOtherInfo(otherInfo: Array<Int8>): Builder {
    (if(this.otherInfo = (otherInfo == null)) { EMPTY_OTHER_INFO } else { Arrays.clone(otherInfo) })
    return this
    }

    public func build(): KEMExtractSpec {
    return KEMExtractSpec(privateKey, encapsulation, algorithmName, keySizeInBits, kdfAlgorithm, otherInfo)
    }

    public func getEncapsulation(): Array<Int8> {
    return Arrays.clone(encapsulation)
    }

    public func getPrivateKey(): PrivateKey {
    return privateKey
    }

}