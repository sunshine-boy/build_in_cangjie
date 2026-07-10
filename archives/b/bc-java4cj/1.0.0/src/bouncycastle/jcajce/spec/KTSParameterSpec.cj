// KTSParameterSpec.cj — 自动翻译
// 源: org.bouncycastle.jcajce.spec.KTSParameterSpec
// 模块: bouncycastle::jcajce::spec

use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::util::Arrays
use std::security

class KTSParameterSpec {

    public func withParameterSpec(parameterSpec: AlgorithmParameterSpec): Builder {
    this.parameterSpec = parameterSpec
    return this
    }

    public func withNoKdf(): Builder {
    this.kdfAlgorithm = null
    return this
    }

    public func withKdfAlgorithm(kdfAlgorithm: AlgorithmIdentifier): Builder {
    if (kdfAlgorithm == null)            {
                throw new NullPointerException("kdfAlgorithm cannot be null") {
    }
    this.kdfAlgorithm = kdfAlgorithm
    return this
    }

    public func build(): KTSParameterSpec {
    return KTSParameterSpec(algorithmName, keySizeInBits, parameterSpec, kdfAlgorithm, otherInfo)
    }

    public func getParameterSpec(): AlgorithmParameterSpec {
    return parameterSpec
    }

}