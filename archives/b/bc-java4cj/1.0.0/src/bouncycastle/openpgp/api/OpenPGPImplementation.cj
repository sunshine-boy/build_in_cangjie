// OpenPGPImplementation.cj — 自动翻译
// 源: org.bouncycastle.openpgp.api.OpenPGPImplementation
// 模块: bouncycastle::openpgp::api

use bouncycastle::bcpg::S2K
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::PGPObjectFactory
use bouncycastle::openpgp::PGPPrivateKey
use bouncycastle::openpgp::PGPPublicKey
use bouncycastle::openpgp::PGPSessionKey
use bouncycastle::openpgp::api::bc::BcOpenPGPImplementation
use bouncycastle::openpgp::operator::KeyFingerPrintCalculator
use bouncycastle::openpgp::operator::PBEDataDecryptorFactory
use bouncycastle::openpgp::operator::PBEKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::PBESecretKeyDecryptorBuilderProvider
use bouncycastle::openpgp::operator::PBESecretKeyEncryptorFactory
use bouncycastle::openpgp::operator::PGPContentSignerBuilder
use bouncycastle::openpgp::operator::PGPContentSignerBuilderProvider
use bouncycastle::openpgp::operator::PGPContentVerifierBuilderProvider
use bouncycastle::openpgp::operator::PGPDataEncryptorBuilder
use bouncycastle::openpgp::operator::PGPDigestCalculatorProvider
use bouncycastle::openpgp::operator::PGPKeyPairGeneratorProvider
use bouncycastle::openpgp::operator::PublicKeyDataDecryptorFactory
use bouncycastle::openpgp::operator::PublicKeyKeyEncryptionMethodGenerator
use bouncycastle::openpgp::operator::SessionKeyDataDecryptorFactory
use std::io

class for {

    static public func setInstance(implementation: OpenPGPImplementation) {
    INSTANCE = implementation
    }

    static public func getInstance(): OpenPGPImplementation {
    if (INSTANCE == null)        {
            setInstance(new BcOpenPGPImplementation()) {
    }
    return INSTANCE
    }

    public func policy(): OpenPGPPolicy {
    return policy
    }

    public func setPolicy(policy: OpenPGPPolicy): OpenPGPImplementation {
    this.policy = policy
    return this
    }

}