// BIP340SignerExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.BIP340SignerExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::generators::ECKeyPairGenerator
use bouncycastle::crypto::params::ECKeyGenerationParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::signers::BIP340Signer
use bouncycastle::util::BigIntegers
use bouncycastle::util::encoders::Hex
use std::security

class BIP340SignerExample {

    static public func main(args: Array<String>) {
    let random: SecureRandom = SecureRandom()
    let kpg: ECKeyPairGenerator = ECKeyPairGenerator()
    kpg.init(new ECKeyGenerationParameters(BIP340Signer.getDomain(), random))
    let kp: AsymmetricCipherKeyPair = kpg.generateKeyPair()
    let priv: ECPrivateKeyParameters = (kp.getPrivate() as ECPrivateKeyParameters)
    let pub: ECPublicKeyParameters = (kp.getPublic() as ECPublicKeyParameters)
    let xOnlyPub: Array<Int8> = BigIntegers.asUnsignedByteArray(32,            pub.getQ().normalize().getAffineXCoord().toBigInteger())
    let message: Array<Int8> = "BIP-340 demo".getBytes()
    let signer: BIP340Signer = BIP340Signer()
    signer.init(true, new ParametersWithRandom(priv, random))
    signer.update(message, 0, message.size)
    let signature: Array<Int8> = signer.generateSignature()
    let verifier: BIP340Signer = BIP340Signer()
    verifier.init(false, BIP340Signer.decodePublicKey(xOnlyPub))
    verifier.update(message, 0, message.size)
    let ok: Bool = verifier.verifySignature(signature)
    stdout.println("public key (x-only): " + Hex.toHexString(xOnlyPub))
    stdout.println("signature:           " + Hex.toHexString(signature))
    stdout.println("verifies:            " + ok)
    }

}