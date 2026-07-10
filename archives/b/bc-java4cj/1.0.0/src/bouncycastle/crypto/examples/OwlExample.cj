// OwlExample.cj — 自动翻译
// 源: org.bouncycastle.crypto.examples.OwlExample
// 模块: bouncycastle::crypto::examples

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::SavableDigest
use bouncycastle::crypto::agreement::owl::OwlAuthenticationFinish
use bouncycastle::crypto::agreement::owl::OwlAuthenticationInitiate
use bouncycastle::crypto::agreement::owl::OwlAuthenticationServerResponse
use bouncycastle::crypto::agreement::owl::OwlClient
use bouncycastle::crypto::agreement::owl::OwlClientRegistration
use bouncycastle::crypto::agreement::owl::OwlCurve
use bouncycastle::crypto::agreement::owl::OwlCurves
use bouncycastle::crypto::agreement::owl::OwlFinishRegistration
use bouncycastle::crypto::agreement::owl::OwlInitialRegistration
use bouncycastle::crypto::agreement::owl::OwlKeyConfirmation
use bouncycastle::crypto::agreement::owl::OwlServer
use bouncycastle::crypto::agreement::owl::OwlServerRegistration
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use std::math
use std::security

class OwlExample {

    static public func main(args: Array<String>) {
    // * Initialization
         *
         * Pick an appropriate elliptic curve to use throughout the exchange.
         * Both participants must use the same group, and the same curve must
         * be used between user registration, user login and password update.
    // OwlCurve curve = OwlCurves.NIST_P256;
    let ecCurve: ECCurve = curve.getCurve()
    let a: BigInt = curve.getA()
    let b: BigInt = curve.getB()
    let g: ECPoint = curve.getG()
    let h: BigInt = curve.getH()
    let n: BigInt = curve.getN()
    let q: BigInt = curve.getQ()
    let clientPassword: String = "password"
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
    stdout.println("(Secret password used by Client: " + clientPassword + ")")
    stdout.println("")
    // * Both participants must use the same hashing algorithm and elliptic
         * curve for registration and authentication.
    // Digest digest = SHA256Digest.newInstance();
    let random: SecureRandom = SecureRandom()
    let clientReg: OwlClientRegistration = new OwlClientRegistration("client", clientPassword.toArray(), curve, digest, random)
    let serverReg: OwlServerRegistration = OwlServerRegistration("server", curve, digest, random)
    let client: OwlClient = new OwlClient("client", clientPassword.toArray(), curve, digest, random)
    let server: OwlServer = OwlServer("server", curve, digest, random)
    // * Initial User Registration.
         *
         * The client initiates registration using its chosen username and
         * password, and sends a payload (over a secure channel) to the server,
         * which stores it internally. Server-side storage is up to the
         * application that uses this handshake.
    // OwlInitialRegistration clientUserRegistration = clientReg.initiateUserRegistration();
    let serverUserRegistration: OwlFinishRegistration = serverReg.registerUseronServer(clientUserRegistration)
    stdout.println("************ User Registration **************")
    stdout.println("Client sends to Server: ")
    stdout.println("Username used to register = " + clientUserRegistration.getClientId())
    stdout.println("pi=" + clientUserRegistration.getPi().toString(16))
    stdout.println("T=" + BigInt(clientUserRegistration.getGt().getEncoded(true)).toString(16))
    stdout.println("")
    stdout.println("Server stores internally: ")
    stdout.println("Username used to register = " + serverUserRegistration.getClientId())
    stdout.println("KP{x3}: {V=" + BigInt(serverUserRegistration.getKnowledgeProofForX3().getV().getEncoded(true)).toString(16) + "; r=" + serverUserRegistration.getKnowledgeProofForX3().getr().toString(16) + "}")
    stdout.println("X3=" + BigInt(serverUserRegistration.getGx3().getEncoded(true)).toString(16))
    stdout.println("pi=" + serverUserRegistration.getPi().toString(16))
    stdout.println("T=" + BigInt(serverUserRegistration.getGt().getEncoded(true)).toString(16))
    stdout.println("")
    // * First Pass.
         *
         * The client initiates the login authentication process by creating
         * and sending a payload to the server.
    // OwlAuthenticationInitiate clientLoginStart = client.authenticationInitiate();
    stdout.println("************ First Pass ************")
    stdout.println("Client sends to server: ")
    stdout.println("Username used to login: " + clientLoginStart.getClientId())
    stdout.println("X1=" + BigInt(clientLoginStart.getGx1().getEncoded(true)).toString(16))
    stdout.println("X2=" + BigInt(clientLoginStart.getGx2().getEncoded(true)).toString(16))
    stdout.println("KP{x1}: {V=" + BigInt(clientLoginStart.getKnowledgeProofForX1().getV().getEncoded(true)).toString(16) + "; r=" + clientLoginStart.getKnowledgeProofForX1().getr().toString(16) + "}")
    stdout.println("KP{x2}: {V=" + BigInt(clientLoginStart.getKnowledgeProofForX2().getV().getEncoded(true)).toString(16) + "; r=" + clientLoginStart.getKnowledgeProofForX2().getr().toString(16) + "}")
    stdout.println("")
    // * Second Pass.
         *
         * The server validates the client's initial payload, then creates and
         * sends its own payload back to the client.
    // OwlAuthenticationServerResponse serverLoginResponse = server.authenticationServerResponse(clientLoginStart, serverUserRegistration);
    stdout.println("************ Second Pass **************")
    stdout.println("Server verifies the client's KP{x1}: OK")
    stdout.println("Server verifies the client's KP{x2}: OK\n")
    stdout.println("Server sends to Client: ")
    stdout.println("Server's unique ID: " + serverLoginResponse.getServerId())
    stdout.println("X3=" + BigInt(serverLoginResponse.getGx3().getEncoded(true)).toString(16))
    stdout.println("X4=" + BigInt(serverLoginResponse.getGx4().getEncoded(true)).toString(16))
    stdout.println("KP{x3}: {V=" + BigInt(serverLoginResponse.getKnowledgeProofForX3().getV().getEncoded(true)).toString(16) + "; r=" + serverLoginResponse.getKnowledgeProofForX3().getr().toString(16) + "}")
    stdout.println("KP{x4}: {V=" + BigInt(serverLoginResponse.getKnowledgeProofForX4().getV().getEncoded(true)).toString(16) + "; r=" + serverLoginResponse.getKnowledgeProofForX4().getr().toString(16) + "}")
    stdout.println("Beta=" + BigInt(serverLoginResponse.getBeta().getEncoded(true)).toString(16))
    stdout.println("KP{Beta}: {V=" + BigInt(serverLoginResponse.getKnowledgeProofForBeta().getV().getEncoded(true)).toString(16) + ", r=" + serverLoginResponse.getKnowledgeProofForBeta().getr().toString(16) + "}")
    stdout.println("")
    // * Third Pass.
         *
         * The client receives and validates the server's response, then sends
         * the final payload of the handshake. In the same pass, the client may
         * send an explicit key confirmation string — optional but recommended.
    // OwlAuthenticationFinish clientLoginEnd = client.authenticationFinish(serverLoginResponse);
    stdout.println("************ Third Pass ************")
    stdout.println("Client verifies the server's KP{x3}: OK")
    stdout.println("Client verifies the server's KP{x4}: OK")
    stdout.println("Client verifies the server's KP{Beta}: OK\n")
    let clientKeyingMaterial: BigInt = client.calculateKeyingMaterial()
    stdout.println("Client computes key material K=" + clientKeyingMaterial.toString(16))
    stdout.println("")
    stdout.println("Client sends to Server: ")
    stdout.println("Username used to login: " + clientLoginEnd.getClientId())
    stdout.println("Alpha=" + BigInt(clientLoginEnd.getAlpha().getEncoded(true)).toString(16))
    stdout.println("KP{Alpha}: {V=" + BigInt(clientLoginEnd.getKnowledgeProofForAlpha().getV().getEncoded(true)).toString(16) + ", r=" + clientLoginEnd.getKnowledgeProofForAlpha().getr().toString(16) + "}")
    stdout.println("r=" + clientLoginEnd.getR().toString(16))
    // The client sends an explicit key confirmation string. This is optional but recommended.
    mended. */        OwlKeyConfirmation clientKCPayload = client.initiateKeyConfirmation(clientKeyingMaterial)
    stdout.println("MacTag=" + clientKCPayload.getMacTag().toString(16))
    stdout.println("")
    // * Fourth Pass.
         *
         * The server receives the client payload, validates it, and uses it to
         * compute its own key. The server may then send an explicit key
         * confirmation string — optional but recommended.
    // System.out.println("********* Fourth Pass ***********");
    server.authenticationServerEnd(clientLoginEnd)
    stdout.println("Server verifies the client's KP{Alpha}: OK")
    stdout.println("Server verifies the client's r: OK\n")
    let serverKeyingMaterial: BigInt = server.calculateKeyingMaterial()
    stdout.println("Server computes key material K=" + serverKeyingMaterial.toString(16))
    stdout.println("")
    let serverKCPayload: OwlKeyConfirmation = server.initiateKeyConfirmation(serverKeyingMaterial)
    server.validateKeyConfirmation(clientKCPayload, serverKeyingMaterial)
    stdout.println("Server checks Client's MacTag for key confirmation: OK\n")
    stdout.println("Server sends to Client:")
    stdout.println("MacTag=" + serverKCPayload.getMacTag().toString(16))
    stdout.println("")
    stdout.println("********* After the fourth Pass ***********")
    client.validateKeyConfirmation(serverKCPayload, clientKeyingMaterial)
    stdout.println("Client checks Server's MacTag for key confirmation: OK")
    stdout.println("")
    // * Derive a session key from the keying material applicable to whatever
         * encryption algorithm you want to use.
    // BigInteger clientKey = deriveSessionKey(clientKeyingMaterial);
    let serverKey: BigInt = deriveSessionKey(serverKeyingMaterial)
    stdout.println("Client's session key \t clientKey=" + clientKey.toString(16))
    stdout.println("Server's session key \t serverKey=" + serverKey.toString(16))
    }

    static public func deriveSessionKey(keyingMaterial: BigInt): BigInt {
    // * Use a secure key derivation function (KDF) to derive the session key.
         * For the purposes of this example we just hash the keying material.
    // SavableDigest digest = SHA256Digest.newInstance();
    let keyByteArray: Array<Int8> = keyingMaterial.toByteArray()
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.update(keyByteArray, 0, keyByteArray.size)
    digest.doFinal(output, 0)
    return BigInt(output)
    }

}