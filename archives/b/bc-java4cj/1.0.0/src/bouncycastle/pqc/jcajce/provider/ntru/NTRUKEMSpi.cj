// NTRUKEMSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntru.NTRUKEMSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntru

use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::ntru::NTRUKeyParameters
use bouncycastle::pqc::crypto::ntru::NTRUParameters
use javax::crypto::KEMSpi
use std::security

class NTRUKEMSpi {

    public func engineNewEncapsulator(publicKey: PublicKey, spec: AlgorithmParameterSpec, secureRandom: SecureRandom): EncapsulatorSpi {
    if (!(publicKey instanceof BCNTRUPublicKey bcPublicKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPublicKey.getKeyParams())
    if (spec == null)        {
            // Do not wrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("NTRU can only accept KTSParameterSpec");
        }
    return new NTRUEncapsulatorSpi(bcPublicKey, (KTSParameterSpec)spec, secureRandom)
    }

    public func engineNewDecapsulator(privateKey: PrivateKey, spec: AlgorithmParameterSpec): DecapsulatorSpi {
    if (!(privateKey instanceof BCNTRUPrivateKey bcPrivateKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPrivateKey.getKeyParams())
    if (spec == null)        {
            // Do not unwrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("NTRU can only accept KTSParameterSpec");
        }
    return new NTRUDecapsulatorSpi(bcPrivateKey, (KTSParameterSpec)spec)
    }

    public func checkKeyParameters(key: NTRUKeyParameters) {
    if (ntruParameters != null && ntruParameters != key.getParameters())        {
            throw new InvalidKeyException("NTRU key mismatch") {
    }
    }

}