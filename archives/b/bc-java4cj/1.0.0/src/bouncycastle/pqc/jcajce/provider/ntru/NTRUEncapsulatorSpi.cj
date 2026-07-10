// NTRUEncapsulatorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.ntru.NTRUEncapsulatorSpi
// 模块: bouncycastle::pqc::jcajce::provider::ntru

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::ntru::NTRUKEMGenerator
use bouncycastle::util::Arrays
use javax::crypto::KEM
use javax::crypto::KEMSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class NTRUEncapsulatorSpi {

    public func engineSecretSize(): Int64 {
    return parameterSpec.getKeySize() / 8
    }

    public func engineEncapsulationSize(): Int64 {
    return publicKey.getKeyParams().getParameters().getEncapsulationLength()
    }

}