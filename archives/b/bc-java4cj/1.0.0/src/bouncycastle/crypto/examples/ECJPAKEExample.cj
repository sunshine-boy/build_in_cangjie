// ECJPAKEExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.ECJPAKEExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::SavableDigest
use bouncycastle::crypto::agreement::ecjpake::ECJPAKECurve
use bouncycastle::crypto::agreement::ecjpake::ECJPAKECurves
use bouncycastle::crypto::agreement::ecjpake::ECJPAKEParticipant
use bouncycastle::crypto::agreement::ecjpake::ECJPAKERound1Payload
use bouncycastle::crypto::agreement::ecjpake::ECJPAKERound2Payload
use bouncycastle::crypto::agreement::ecjpake::ECJPAKERound3Payload
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::math::ec::ECPoint
use std::math
use std::security

class ECJPAKEExample {

    static public func main(args[]: String) {
    // -DM 48 System.out.print
    // * Initialization
         *
         * Pick an appropriate elliptic curve to use throughout the exchange.
         * Note that both participants must use the same group.
    ut.print       */        ECJPAKECurve curve = ECJPAKECurves.NIST_P256
    //        ECCurve ecCurve = curve.getCurve();
    let a: BigInt = curve.getA()
    let b: BigInt = curve.getB()
    let g: ECPoint = curve.getG()
    let h: BigInt = curve.getH()
    let n: BigInt = curve.getN()
    let q: BigInt = curve.getQ()
    let alicePassword: String = "password"
    let bobPassword: String = "password"
    stdout.println("********* Initialization **********")
    stdout.println("Public parameters for the elliptic curve over prime field:")
    stdout.println("Curve param a (" + a.bitLength() + " bits): " + a.toString(16))
    stdout.println("Curve param b (" + b.bitLength() + " bits): " + b.toString(16))
    stdout.println("Co-factor h (" + h.bitLength() + " bits): " + h.toString(16))
    stdout.println("Base point G (" + g.getEncoded(true).length + " bytes): " + BigInt(g.getEncoded(true)).toString(16))
    stdout.println("X coord of G (G not normalised) (" + g.getXCoord().toBigInteger().bitLength() + " bits): " + g.getXCoord().toBigInteger().toString(16))
    stdout.println("y coord of G (G not normalised) (" + g.getYCoord().toBigInteger().bitLength() + " bits): " + g.getYCoord().toBigInteger().toString(16))
    stdout.println("Order of the base point n (" + n.bitLength() + " bits): " + n.toString(16))
    stdout.println("Prime field q (" + q.bitLength() + " bits): " + q.toString(16))
    stdout.println("")
    stdout.println("(Secret passwords used by Alice and Bob: " +            "\"" + alicePassword + "\" and \"" + bobPassword + "\")\n")
    // * Both participants must use the same hashing algorithm.
    // Digest digest = SHA256Digest.newInstance();
    let random: SecureRandom = SecureRandom()
    let alice: ECJPAKEParticipant = new ECJPAKEParticipant("alice", alicePassword.toArray(), curve, digest, random)
    let bob: ECJPAKEParticipant = new ECJPAKEParticipant("bob", bobPassword.toArray(), curve, digest, random)
    // * Round 1
         *
         * Alice and Bob each generate a round 1 payload, and send it to each other.
    // ECJPAKERound1Payload aliceRound1Payload = alice.createRound1PayloadToSend();
    let bobRound1Payload: ECJPAKERound1Payload = bob.createRound1PayloadToSend()
    stdout.println("************ Round 1 **************")
    stdout.println("Alice sends to Bob: ")
    stdout.println("g^{x1}=" + BigInt(aliceRound1Payload.getGx1().getEncoded(true)).toString(16))
    stdout.println("g^{x2}=" + BigInt(aliceRound1Payload.getGx2().getEncoded(true)).toString(16))
    stdout.println("KP{x1}: {V=" + BigInt(aliceRound1Payload.getKnowledgeProofForX1().getV().getEncoded(true)).toString(16) + "; r=" + aliceRound1Payload.getKnowledgeProofForX1().getr().toString(16) + "}")
    stdout.println("KP{x2}: {V=" + BigInt(aliceRound1Payload.getKnowledgeProofForX2().getV().getEncoded(true)).toString(16) + "; r=" + aliceRound1Payload.getKnowledgeProofForX2().getr().toString(16) + "}")
    stdout.println("")
    stdout.println("Bob sends to Alice: ")
    stdout.println("g^{x3}=" + BigInt(bobRound1Payload.getGx1().getEncoded(true)).toString(16))
    stdout.println("g^{x4}=" + BigInt(bobRound1Payload.getGx2().getEncoded(true)).toString(16))
    stdout.println("KP{x3}: {V=" + BigInt(bobRound1Payload.getKnowledgeProofForX1().getV().getEncoded(true)).toString(16) + "; r=" + bobRound1Payload.getKnowledgeProofForX1().getr().toString(16) + "}")
    stdout.println("KP{x4}: {V=" + BigInt(bobRound1Payload.getKnowledgeProofForX2().getV().getEncoded(true)).toString(16) + "; r=" + bobRound1Payload.getKnowledgeProofForX2().getr().toString(16) + "}")
    stdout.println("")
    // * Each participant must then validate the received payload for round 1
    // alice.validateRound1PayloadReceived(bobRound1Payload);
    stdout.println("Alice checks g^{x4}!=1: OK")
    stdout.println("Alice checks KP{x3}: OK")
    stdout.println("Alice checks KP{x4}: OK")
    stdout.println("")
    bob.validateRound1PayloadReceived(aliceRound1Payload)
    stdout.println("Bob checks g^{x2}!=1: OK")
    stdout.println("Bob checks KP{x1},: OK")
    stdout.println("Bob checks KP{x2},: OK")
    stdout.println("")
    // * Round 2
         *
         * Alice and Bob each generate a round 2 payload, and send it to each other.
    // ECJPAKERound2Payload aliceRound2Payload = alice.createRound2PayloadToSend();
    let bobRound2Payload: ECJPAKERound2Payload = bob.createRound2PayloadToSend()
    stdout.println("************ Round 2 **************")
    stdout.println("Alice sends to Bob: ")
    stdout.println("A=" + BigInt(aliceRound2Payload.getA().getEncoded(true)).toString(16))
    stdout.println("KP{x2*s}: {V=" + BigInt(aliceRound2Payload.getKnowledgeProofForX2s().getV().getEncoded(true)).toString(16) + ", r=" + aliceRound2Payload.getKnowledgeProofForX2s().getr().toString(16) + "}")
    stdout.println("")
    stdout.println("Bob sends to Alice")
    stdout.println("B=" + BigInt(bobRound2Payload.getA().getEncoded(true)).toString(16))
    stdout.println("KP{x4*s}: {V=" + BigInt(bobRound2Payload.getKnowledgeProofForX2s().getV().getEncoded(true)).toString(16) + ", r=" + bobRound2Payload.getKnowledgeProofForX2s().getr().toString(16) + "}")
    stdout.println("")
    // * Each participant must then validate the received payload for round 2
    // alice.validateRound2PayloadReceived(bobRound2Payload);
    stdout.println("Alice checks KP{x4*s}: OK\n")
    bob.validateRound2PayloadReceived(aliceRound2Payload)
    stdout.println("Bob checks KP{x2*s}: OK\n")
    // * After round 2, each participant computes the keying material.
    // BigInteger aliceKeyingMaterial = alice.calculateKeyingMaterial();
    let bobKeyingMaterial: BigInt = bob.calculateKeyingMaterial()
    stdout.println("********* After round 2 ***********")
    stdout.println("Alice computes key material \t K=" + aliceKeyingMaterial.toString(16))
    stdout.println("Bob computes key material \t K=" + bobKeyingMaterial.toString(16))
    stdout.println()
    // * You must derive a session key from the keying material applicable
         * to whatever encryption algorithm you want to use.
    // BigInteger aliceKey = deriveSessionKey(aliceKeyingMaterial);
    let bobKey: BigInt = deriveSessionKey(bobKeyingMaterial)
    // * At this point, you can stop and use the session keys if you want.
         * This is implicit key confirmation.
         *
         * If you want to explicitly confirm that the key material matches,
         * you can continue on and perform round 3.
    // * Round 3
         *
         * Alice and Bob each generate a round 3 payload, and send it to each other.
    // */        ECJPAKERound3Payload aliceRound3Payload = alice.createRound3PayloadToSend(aliceKeyingMaterial);
    let bobRound3Payload: ECJPAKERound3Payload = bob.createRound3PayloadToSend(bobKeyingMaterial)
    // -DM 11grad System.out.println
    t.println        stdout.println("************ Round 3 **************")
    stdout.println("Alice sends to Bob: ")
    stdout.println("MacTag=" + aliceRound3Payload.getMacTag().toString(16))
    stdout.println("")
    stdout.println("Bob sends to Alice: ")
    stdout.println("MacTag=" + bobRound3Payload.getMacTag().toString(16))
    stdout.println("")
    // * Each participant must then validate the received payload for round 3
    // alice.validateRound3PayloadReceived(bobRound3Payload, aliceKeyingMaterial);
    stdout.println("Alice checks MacTag: OK\n")
    bob.validateRound3PayloadReceived(aliceRound3Payload, bobKeyingMaterial)
    stdout.println("Bob checks MacTag: OK\n")
    stdout.println()
    stdout.println("MacTags validated, therefore the keying material matches.")
    }

    static public func deriveSessionKey(keyingMaterial: BigInt): BigInt {
    // * You should use a secure key derivation function (KDF) to derive the session key.
         *
         * For the purposes of this example, I'm just going to use a hash of the keying material.
    // SavableDigest digest = SHA256Digest.newInstance();
    let keyByteArray: Array<Int8> = keyingMaterial.toByteArray()
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(keyByteArray, 0, keyByteArray.size)
    digest.doFinal(output, 0)
    return BigInt(output)
    }

}