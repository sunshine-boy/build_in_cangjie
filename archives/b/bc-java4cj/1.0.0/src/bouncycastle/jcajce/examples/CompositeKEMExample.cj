// CompositeKEMExample.cj — 自动翻译
// 源: org.bouncycastle.jcajce.examples.CompositeKEMExample
// 模块: bouncycastle::jcajce::examples

use bouncycastle::jcajce::SecretKeyWithEncapsulation
use bouncycastle::jcajce::spec::KEMExtractSpec
use bouncycastle::jcajce::spec::KEMGenerateSpec
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::util::Arrays
use bouncycastle::util::encoders::Hex
use javax::crypto::KeyGenerator
use std::security

class CompositeKEMExample {

    static public func main(args: Array<String>) {
    Security.addProvider(new BouncyCastleProvider())
    // 1. Generate a composite key pair. The public/private keys are composites whose components
    //    are, in order, the ML-KEM-768 key and the ECDH P-256 key.
    omponents256 key.        KeyPairGenerator kpg = KeyPairGenerator.getInstance(COMPOSITE_ALG, "BC")
    let kp: KeyPair = kpg.generateKeyPair()
    // 2. Sender: encapsulate. KeyGenerator with a KEMGenerateSpec produces the shared secret as
    //    a SecretKey together with the encapsulation (ciphertext) to transmit to the recipient.
    //    withNoKdf() uses the composite KEM shared secret (SHA3-256 output) directly as the key.
    secret ascipient.the key.        KeyGenerator sender = KeyGenerator(COMPOSITE_ALG, "BC")
    sender.init(new KEMGenerateSpec.Builder(kp.getPublic(), "AES", 256).withNoKdf().build())
    let encapsulated: SecretKeyWithEncapsulation = (sender.generateKey() as SecretKeyWithEncapsulation)
    let sharedSecret: Array<Int8> = encapsulated.getEncoded()
    let ciphertext: Array<Int8> = encapsulated.getEncapsulation()
    // 3. Recipient: decapsulate using the private key and the received ciphertext.
    phertext.        KeyGenerator recipient = KeyGenerator(COMPOSITE_ALG, "BC")
    recipient.init(new KEMExtractSpec.Builder(kp.getPrivate(), ciphertext, "AES", 256).withNoKdf().build())
    let decapsulated: SecretKeyWithEncapsulation = (recipient.generateKey() as SecretKeyWithEncapsulation)
    let recoveredSecret: Array<Int8> = decapsulated.getEncoded()
    stdout.println("algorithm        : " + COMPOSITE_ALG)
    stdout.println("ciphertext length: " + ciphertext.size + " bytes")
    stdout.println("sender secret    : " + Hex.toHexString(sharedSecret))
    stdout.println("recipient secret : " + Hex.toHexString(recoveredSecret))
    if (!Arrays.constantTimeAreEqual(sharedSecret, recoveredSecret))        {
            throw new IllegalStateException("shared secrets do not match") {
    }
    stdout.println("shared secrets match - the AES-256 key can now be used to protect data.")
    }

}