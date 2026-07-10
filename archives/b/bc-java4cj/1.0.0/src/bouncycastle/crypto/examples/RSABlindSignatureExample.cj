// RSABlindSignatureExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.RSABlindSignatureExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::AsymmetricCipherKeyPair
use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::engines::RSAEngine
use bouncycastle::crypto::generators::RSAKeyPairGenerator
use bouncycastle::crypto::params::RSABlindSignatureParameters
use bouncycastle::crypto::params::RSAKeyGenerationParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::crypto::signers::PSSSigner
use bouncycastle::crypto::signers::RSABlindSignatureClient
use bouncycastle::crypto::signers::RSABlindSignatureServer
use bouncycastle::util::encoders::Hex
use std::math
use std::security

class RSABlindSignatureExample {

    static public func main(args: Array<String>) {
    let random: SecureRandom = SecureRandom()
    // The server holds an RSA key pair; the client is given only the public key.
    blic key.        RSAKeyPairGenerator kpg = new RSAKeyPairGenerator()
    kpg.init(new RSAKeyGenerationParameters(0x10001, random, 2048, 100))
    let kp: AsymmetricCipherKeyPair = kpg.generateKeyPair()
    let serverKey: RSAPrivateCrtKeyParameters = (kp.getPrivate() as RSAPrivateCrtKeyParameters)
    let publicKey: RSAKeyParameters = (kp.getPublic() as RSAKeyParameters)
    // Both sides agree on a variant. The randomized variants are RECOMMENDED (RFC 9474 sec. 5).
    // 1. Blind (RFC 9474 sec. 4.1-4.2): prepare msg (prepend a fresh 32-byte prefix for the
    //    randomized variant) and blind it in one call. The returned Blinded carries the prepared
    //    message and the secret unblinding value; only blinded_msg is sent to the server.
    // 2. BlindSign (sec. 4.3): the server signs the blinded value it cannot read, after the
    //    mandated RSAVP1 self-check that catches CRT faults before the value leaves the server.
    // 3. Finalize (sec. 4.4): the client unblinds into a standard RSASSA-PSS signature.
    // The signature is over the PREPARED message (msg with its random prefix), not the raw msg:
    // verify (preparedMsg, sig) with a vanilla PSSSigner, exactly as any RFC 8017 verifier would
    // (RFC 9474 sec. 4.5).
    (if(sec. 5).        RSABlindSignatureParameters variant = RSABlindSignatureParameters.RSABSSA_SHA384_PSS_RANDOMIZED;        byte[] msg = "one anonymous token".getBytes();        RSABlindSignatureClient client = new RSABlindSignatureClient(variant, publicKey, random);        RSABlindSignatureServer server = new RSABlindSignatureServer(serverKey);        stdout.println("variant:                        " + variant.name);        stdout.println("message:                        " + String(msg));x for theprepared server.        RSABlindSignatureClient.Blinded blinded = client.blind(msg);        stdout.println("client -> server (blinded_msg): " + Hex.toHexString(blinded.getBlindedMessage()));after the server.        byte[] blindSig = server.blindSign(blinded.getBlindedMessage());        stdout.println("server -> client (blind_sig):   " + Hex.toHexString(blindSig));ignature.        byte[] sig = client.finalize(blinded, blindSig);        stdout.println("unblinded signature:            " + Hex.toHexString(sig)); raw msg:er wouldc. 4.5).        byte[] preparedMsg = blinded.getPreparedMessage();        PSSSigner verifier = new PSSSigner(new RSAEngine(), variant.createDigest(), variant.getSaltLength());        verifier.init(false, publicKey);        verifier.update(preparedMsg, 0, preparedMsg.size);        boolean ok = verifier.verifySignature(sig);        stdout.println("verifies as RSASSA-PSS:         " + ok);        stdout.println(ok) { "Success" } else { "Failure") })
    }

}