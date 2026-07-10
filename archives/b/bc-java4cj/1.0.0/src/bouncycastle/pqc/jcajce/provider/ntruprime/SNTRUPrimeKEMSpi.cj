// SNTRUPrimeKEMSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.SNTRUPrimeKEMSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeKeyParameters
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeParameters
use javax::crypto::KEMSpi
use std::security

class SNTRUPrimeKEMSpi {

    public func engineNewEncapsulator(publicKey: PublicKey, spec: AlgorithmParameterSpec, secureRandom: SecureRandom): EncapsulatorSpi {
    if (!(publicKey instanceof BCSNTRUPrimePublicKey bcPublicKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPublicKey.getKeyParams())
    if (spec == null)        {
            // Do not wrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("SNTRUPrime can only accept KTSParameterSpec");
        }
    return new SNTRUPrimeEncapsulatorSpi(bcPublicKey, (KTSParameterSpec)spec, secureRandom)
    }

    public func engineNewDecapsulator(privateKey: PrivateKey, spec: AlgorithmParameterSpec): DecapsulatorSpi {
    if (!(privateKey instanceof BCSNTRUPrimePrivateKey bcPrivateKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPrivateKey.getKeyParams())
    if (spec == null)        {
            // Do not unwrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("SNTRUPrime can only accept KTSParameterSpec");
        }
    return new SNTRUPrimeDecapsulatorSpi(bcPrivateKey, (KTSParameterSpec)spec)
    }

    public func checkKeyParameters(key: SNTRUPrimeKeyParameters) {
    if (sntruPrimeParameters != null && sntruPrimeParameters != key.getParameters())        {
            throw new InvalidKeyException("SNTRUPrime key mismatch") {
    }
    }

}