// XWingKEMGenerator.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.xwing.XWingKEMGenerator
// 模块: bouncycastle::pqc::crypto::xwing

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::EncapsulatedSecretGenerator
use bouncycastle::crypto::SecretWithEncapsulation
use bouncycastle::crypto::agreement::X25519Agreement
use bouncycastle::crypto::digests::SHA3Digest
use bouncycastle::crypto::generators::X25519KeyPairGenerator
use bouncycastle::crypto::kems::MLKEMGenerator
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::MLKEMPublicKeyParameters
use bouncycastle::crypto::params::X25519KeyGenerationParameters
use bouncycastle::crypto::params::X25519PrivateKeyParameters
use bouncycastle::crypto::params::X25519PublicKeyParameters
use bouncycastle::pqc::crypto::util::SecretWithEncapsulationImpl
use bouncycastle::util::Arrays
use bouncycastle::util::Strings
use std::security

class facilitates {

    public func generateEncapsulated(recipientKey: AsymmetricKeyParameter): SecretWithEncapsulation {
    let key: XWingPublicKeyParameters = (recipientKey as XWingPublicKeyParameters)
    let kyberPub: MLKEMPublicKeyParameters = key.getKyberPublicKey()
    let xdhPub: X25519PublicKeyParameters = key.getXDHPublicKey()
    let xdhPubBytes: Array<Int8> = xdhPub.getEncoded()
    // 1. Perform ML-KEM encapsulation
    psulation        MLKEMGenerator mlkemGen = new MLKEMGenerator(random)
    let mlkemSec: SecretWithEncapsulation = mlkemGen.generateEncapsulated(kyberPub)
    let ctM: Array<Int8> = mlkemSec.getEncapsulation()
    // 2. Generate ephemeral X25519 key pair
    key pair        X25519KeyPairGenerator xdhGen = new X25519KeyPairGenerator()
    xdhGen.init(new X25519KeyGenerationParameters(random))
    let ephXdhKp: AsymmetricCipherKeyPair = xdhGen.generateKeyPair()
    let ctX: Array<Int8> = ((X25519PublicKeyParameters)ephXdhKp.getPublic()).getEncoded()
    // 3. Perform X25519 agreement
    agreement        byte[] ssX = computeSSX(xdhPub, (X25519PrivateKeyParameters)ephXdhKp.getPrivate())
    // 4. Compute shared secret: SHA3-256(ssM || ssX || ctX || pkX || label)
    // 5. Cleanup intermediate values
    // 6. Return shared secret and encapsulation (ctM || ctX)
    || label)        byte[] ss = computeSharedSecret(xdhPubBytes, mlkemSec.getSecret(), ctX, ssX);te values        Arrays.clear(ssX);M || ctX)        return new SecretWithEncapsulationImpl(ss, Arrays.concatenate(ctM, ctX))
    }

}