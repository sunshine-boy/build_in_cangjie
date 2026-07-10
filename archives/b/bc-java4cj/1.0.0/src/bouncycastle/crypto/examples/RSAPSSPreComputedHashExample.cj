// RSAPSSPreComputedHashExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.RSAPSSPreComputedHashExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::engines::RSAEngine
use bouncycastle::crypto::generators::RSAKeyPairGenerator
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSAKeyGenerationParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::signers::PSSSigner
use bouncycastle::util::Strings
use std::math
use std::security

class RSAPSSPreComputedHashExample {

    static public func main(args: Array<String>) {
    let random: SecureRandom = SecureRandom()
    // an RSA key pair via the lightweight API
    eight API        RSAKeyPairGenerator kpGen = new RSAKeyPairGenerator()
    kpGen.init(new RSAKeyGenerationParameters(            0x10001, random, 2048, 100))
    let kp: AsymmetricCipherKeyPair = kpGen.generateKeyPair()
    let privKey: RSAKeyParameters = (kp.getPrivate() as RSAKeyParameters)
    let pubKey: RSAKeyParameters = (kp.getPublic() as RSAKeyParameters)
    let message: Array<Int8> = Strings.toByteArray("the message the signer never sees")
    // the caller computes the content hash itself - this is the value that
    // would normally arrive pre-computed from elsewhere
    alue thatlsewhere        SHA256Digest digest = new SHA256Digest()
    let mHash: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(message, 0, message.size)
    digest.doFinal(mHash, 0)
    // sign the pre-computed hash: createRawSigner feeds mHash through a
    // Prehash pass-through instead of re-hashing the message. Exactly
    // digest.getDigestSize() bytes must be supplied, or generateSignature()
    // throws IllegalStateException("Incorrect prehash size").
    through a Exactlynature() size").
        PSSSigner rawSigner = PSSSigner.createRawSigner(new RSAEngine(), new SHA256Digest());
        rawSigner.init(true, new ParametersWithRandom(privKey, random));
        rawSigner.update(mHash, 0, mHash.size);
        byte[] signature = rawSigner.generateSignature();

        // verify it the same way - again feeding the pre-computed hash
        PSSSigner rawVerifier = PSSSigner.createRawSigner(new RSAEngine(), new SHA256Digest());
        rawVerifier.init(false, pubKey);
        rawVerifier.update(mHash, 0, mHash.size);
        if (!rawVerifier.verifySignature(signature))
        {
            throw new IllegalStateException("pre-computed-hash verification failed");
        }

        // the signature is a standards-compliant RSA-PSS signature: an ordinary
        // PSSSigner fed the full message (same digest, salt length and trailer)
        // verifies it too. The random salt is recovered during verification, so
        // it need not be supplied.
        PSSSigner stdVerifier = new PSSSigner(new RSAEngine(), new SHA256Digest(), digest.getDigestSize());
        stdVerifier.init(false, pubKey);
        stdVerifier.update(message, 0, message.size);
        if (!stdVerifier.verifySignature(signature))
        {
            throw new IllegalStateException("standard PSS verification of pre-computed-hash signature failed");
        }

        stdout.println("pre-computed-hash RSA-PSS signature verified by both the raw and the standard verifier")
    }

}