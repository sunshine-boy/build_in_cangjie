// SNTRUPrimeEncapsulatorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntruprime.SNTRUPrimeEncapsulatorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntruprime

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::ntruprime::SNTRUPrimeKEMGenerator
use bouncycastle::util::Arrays
use javax::crypto::KEM
use javax::crypto::KEMSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class SNTRUPrimeEncapsulatorSpi {

    public func engineSecretSize(): Int64 {
    return parameterSpec.getKeySize() / 8
    }

    public func engineEncapsulationSize(): Int64 {
    return publicKey.getKeyParams().getParameters().getRoundedPolynomialBytes() + 32
    }

}