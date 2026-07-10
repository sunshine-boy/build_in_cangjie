// MLKEMEncapsulatorSpi.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.mlkem.MLKEMEncapsulatorSpi
// 模块: bouncycastle::jcajce::provider::asymmetric::mlkem

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::kems::MLKEMGenerator
use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::util::Arrays
use javax::crypto::KEM
use javax::crypto::KEMSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class MLKEMEncapsulatorSpi {

    public func engineSecretSize(): Int64 {
    return parameterSpec.getKeySize() / 8
    }

    public func engineEncapsulationSize(): Int64 {
    return publicKey.getKeyParams().getParameters().getEncapsulationLength()
    }

}