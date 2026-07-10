// MLKEMSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.MLKEMSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::crypto::params::MLKEMKeyParameters
use bouncycastle::crypto::params::MLKEMParameters
use bouncycastle::jcajce::spec::KTSParameterSpec
use javax::crypto::KEMSpi
use std::security

class MLKEMSpi {

    public func engineNewEncapsulator(publicKey: PublicKey, spec: AlgorithmParameterSpec, secureRandom: SecureRandom): EncapsulatorSpi {
    if (!(publicKey instanceof BCMLKEMPublicKey bcPublicKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPublicKey.getKeyParams())
    if (spec == null)        {
            // Do not wrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("ML-KEM can only accept KTSParameterSpec");
        }
    return new MLKEMEncapsulatorSpi(bcPublicKey, (KTSParameterSpec)spec, secureRandom)
    }

    public func engineNewDecapsulator(privateKey: PrivateKey, spec: AlgorithmParameterSpec): DecapsulatorSpi {
    if (!(privateKey instanceof BCMLKEMPrivateKey bcPrivateKey))        {
            throw new InvalidKeyException("unsupported key type") {
    }
    checkKeyParameters(bcPrivateKey.getKeyParams())
    if (spec == null)        {
            // Do not unwrap key, no KDF
            spec = new KTSParameterSpec.Builder("Generic", 256).withNoKdf().build() {
    }
    else if (!(spec instanceof KTSParameterSpec))        {
            throw new InvalidAlgorithmParameterException("ML-KEM can only accept KTSParameterSpec");
        }
    return new MLKEMDecapsulatorSpi(bcPrivateKey, (KTSParameterSpec)spec)
    }

    public func checkKeyParameters(key: MLKEMKeyParameters) {
    if (mlkemParameters != null && mlkemParameters != key.getParameters())        {
            throw new InvalidKeyException("ML-KEM key mismatch") {
    }
    }

}