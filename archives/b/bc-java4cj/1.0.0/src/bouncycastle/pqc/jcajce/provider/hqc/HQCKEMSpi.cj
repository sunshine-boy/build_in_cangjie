// HQCKEMSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.hqc.HQCKEMSpi
// 模块: bouncycastle::pqc::jcajce::provider::hqc

use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::hqc::HQCKeyParameters
use bouncycastle::pqc::crypto::hqc::HQCParameters
use javax::crypto::KEMSpi
use std::security

class HQCKEMSpi {

    public func engineNewEncapsulator(publicKey: PublicKey, spec: AlgorithmParameterSpec, secureRandom: SecureRandom): EncapsulatorSpi {
    if (!(publicKey instanceof BCHQCPublicKey bcPublicKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPublicKey.getKeyParams())
    if (spec == null)        {
            // Do not wrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("HQC can only accept KTSParameterSpec");
        }
    return new HQCEncapsulatorSpi(bcPublicKey, (KTSParameterSpec)spec, secureRandom)
    }

    public func engineNewDecapsulator(privateKey: PrivateKey, spec: AlgorithmParameterSpec): DecapsulatorSpi {
    if (!(privateKey instanceof BCHQCPrivateKey bcPrivateKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPrivateKey.getKeyParams())
    if (spec == null)        {
            // Do not unwrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("HQC can only accept KTSParameterSpec");
        }
    return new HQCDecapsulatorSpi(bcPrivateKey, (KTSParameterSpec)spec)
    }

    public func checkKeyParameters(key: HQCKeyParameters) {
    if (hqcParameters != null && hqcParameters != key.getParameters())        {
            throw new InvalidKeyException("HQC key mismatch") {
    }
    }

}