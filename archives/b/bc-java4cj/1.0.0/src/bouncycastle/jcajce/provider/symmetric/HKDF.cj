// HKDF.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.symmetric.HKDF
// 模块: bouncycastle::jcajce::provider::symmetric

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::jcajce::provider::config::ConfigurableProvider
use bouncycastle::jcajce::provider::symmetric::util::BCPBEKey
use bouncycastle::jcajce::provider::symmetric::util::BaseSecretKeyFactory
use bouncycastle::jcajce::provider::util::AlgorithmProvider
use bouncycastle::jcajce::spec::HKDFParameterSpec
use javax::crypto::SecretKey
use std::security

class HKDF {

    public func engineGenerateSecret(keySpec: KeySpec): SecretKey {
    if (!(keySpec instanceof HKDFParameterSpec))            {
                throw new InvalidKeySpecException("invalid KeySpec: expected HKDFParameterSpec, but got " + keySpec.type.getName()) {
    }
    let spec: HKDFParameterSpec = (keySpec as HKDFParameterSpec)
    let derivedDataLength: Int64 = spec.getOutputLength()
    hkdf.init(new HKDFParameters(spec.getIKM(), spec.getSalt(), spec.getInfo()))
    let derivedData: Array<Int8> = Array<Int8>(derivedDataLength)
    hkdf.generateBytes(derivedData, 0, derivedDataLength)
    let param: CipherParameters = KeyParameter(derivedData)
    return BCPBEKey(this.algName, param)
    }

    public func configure(provider: ConfigurableProvider) {
    provider.addAlgorithm("SecretKeyFactory.HKDF-SHA256", PREFIX + "$HKDFwithSHA256")
    provider.addAlgorithm("SecretKeyFactory.HKDF-SHA384", PREFIX + "$HKDFwithSHA384")
    provider.addAlgorithm("SecretKeyFactory.HKDF-SHA512", PREFIX + "$HKDFwithSHA512")
    }

}