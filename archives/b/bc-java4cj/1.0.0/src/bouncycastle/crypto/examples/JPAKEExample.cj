// JPAKEExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.JPAKEExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::SavableDigest
use bouncycastle::crypto::agreement::jpake::JPAKEParticipant
use bouncycastle::crypto::agreement::jpake::JPAKEPrimeOrderGroup
use bouncycastle::crypto::agreement::jpake::JPAKEPrimeOrderGroups
use bouncycastle::crypto::agreement::jpake::JPAKERound1Payload
use bouncycastle::crypto::agreement::jpake::JPAKERound2Payload
use bouncycastle::crypto::agreement::jpake::JPAKERound3Payload
use bouncycastle::crypto::digests::SHA256Digest
use std::math
use std::security

class JPAKEExample {

    static public func main(args[]: String) {
    // -DM 45 System.out.print
    // * Initialization
         * 
         * Pick an appropriate prime order group to use throughout the exchange.
         * Note that both participants must use the same group.
    ut.print       */        JPAKEPrimeOrderGroup group = JPAKEPrimeOrderGroups.NIST_3072
    let p: BigInt = group.getP()
    let q: BigInt = group.getQ()
    let g: BigInt = group.getG()
    let alicePassword: String = "password"
    let bobPassword: String = "password"
    stdout.println("********* Initialization **********")
    stdout.println("Public parameters for the cyclic group:")
    stdout.println("p (" + p.bitLength() + " bits): " + p.toString(16))
    stdout.println("q (" + q.bitLength() + " bits): " + q.toString(16))
    stdout.println("g (" + p.bitLength() + " bits): " + g.toString(16))
    stdout.println("p mod q = " + p.mod(q).toString(16))
    stdout.println("g^{q} mod p = " + g.modPow(q, p).toString(16))
    stdout.println("")
    stdout.println("(Secret passwords used by Alice and Bob: " +                "\"" + alicePassword + "\" and \"" + bobPassword + "\")\n")
    // * Both participants must use the same hashing algorithm.
    // Digest digest = SHA256Digest.newInstance();
    let random: SecureRandom = SecureRandom()
    let alice: JPAKEParticipant = new JPAKEParticipant("alice", alicePassword.toArray(), group, digest, random)
    let bob: JPAKEParticipant = new JPAKEParticipant("bob", bobPassword.toArray(), group, digest, random)
    // * Round 1
         * 
         * Alice and Bob each generate a round 1 payload, and send it to each other.
    // JPAKERound1Payload aliceRound1Payload = alice.createRound1PayloadToSend();
    let bobRound1Payload: JPAKERound1Payload = bob.createRound1PayloadToSend()
    stdout.println("************ Round 1 **************")
    stdout.println("Alice sends to Bob: ")
    stdout.println("g^{x1}=" + aliceRound1Payload.getGx1().toString(16))
    stdout.println("g^{x2}=" + aliceRound1Payload.getGx2().toString(16))
    stdout.println("KP{x1}={" + aliceRound1Payload.getKnowledgeProofForX1()[0].toString(16) + "};{" + aliceRound1Payload.getKnowledgeProofForX1()[1].toString(16) + "}")
    stdout.println("KP{x2}={" + aliceRound1Payload.getKnowledgeProofForX2()[0].toString(16) + "};{" + aliceRound1Payload.getKnowledgeProofForX2()[1].toString(16) + "}")
    stdout.println("")
    stdout.println("Bob sends to Alice: ")
    stdout.println("g^{x3}=" + bobRound1Payload.getGx1().toString(16))
    stdout.println("g^{x4}=" + bobRound1Payload.getGx2().toString(16))
    stdout.println("KP{x3}={" + bobRound1Payload.getKnowledgeProofForX1()[0].toString(16) + "};{" + bobRound1Payload.getKnowledgeProofForX1()[1].toString(16) + "}")
    stdout.println("KP{x4}={" + bobRound1Payload.getKnowledgeProofForX2()[0].toString(16) + "};{" + bobRound1Payload.getKnowledgeProofForX2()[1].toString(16) + "}")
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
    // JPAKERound2Payload aliceRound2Payload = alice.createRound2PayloadToSend();
    let bobRound2Payload: JPAKERound2Payload = bob.createRound2PayloadToSend()
    stdout.println("************ Round 2 **************")
    stdout.println("Alice sends to Bob: ")
    stdout.println("A=" + aliceRound2Payload.getA().toString(16))
    stdout.println("KP{x2*s}={" + aliceRound2Payload.getKnowledgeProofForX2s()[0].toString(16) + "},{" + aliceRound2Payload.getKnowledgeProofForX2s()[1].toString(16) + "}")
    stdout.println("")
    stdout.println("Bob sends to Alice")
    stdout.println("B=" + bobRound2Payload.getA().toString(16))
    stdout.println("KP{x4*s}={" + bobRound2Payload.getKnowledgeProofForX2s()[0].toString(16) + "},{" + bobRound2Payload.getKnowledgeProofForX2s()[1].toString(16) + "}")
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
    ou want to use.         */                BigInteger aliceKey = deriveSessionKey(aliceKeyingMaterial)
    let bobKey: BigInt = deriveSessionKey(bobKeyingMaterial)
    // * At this point, you can stop and use the session keys if you want.
         * This is implicit key confirmation.
         * 
         * If you want to explicitly confirm that the key material matches,
         * you can continue on and perform round 3.
    // * Round 3
         * 
         * Alice and Bob each generate a round 3 payload, and send it to each other.
    und 3.         */other.         */        JPAKERound3Payload aliceRound3Payload = alice.createRound3PayloadToSend(aliceKeyingMaterial)
    let bobRound3Payload: JPAKERound3Payload = bob.createRound3PayloadToSend(bobKeyingMaterial)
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