// HQCEncapsulatorSpi.cj — 自动翻译
// 源: org.bouncycastle.pqc.jcajce.provider.hqc.HQCEncapsulatorSpi
// 模块: bouncycastle::pqc::jcajce::provider::hqc

use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::jcajce::provider::asymmetric::util::KdfUtil
use bouncycastle::jcajce::spec::KTSParameterSpec
use bouncycastle::pqc::crypto::hqc::HQCKEMGenerator
use bouncycastle::util::Arrays
use javax::crypto::KEM
use javax::crypto::KEMSpi
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::collection
use std::security

class HQCEncapsulatorSpi {

    public func engineSecretSize(): Int64 {
    return parameterSpec.getKeySize() / 8
    }

    public func engineEncapsulationSize(): Int64 {
    return publicKey.getKeyParams().getParameters().getEncapsulationLength()
    }

}