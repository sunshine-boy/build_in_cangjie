// RSABlindSignatureClient.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.RSABlindSignatureClient
// 模块: bouncycastle::crypto::signers

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::engines::RSABlindingEngine
use bouncycastle::crypto::engines::RSAEngine
use bouncycastle::crypto::generators::RSABlindingFactorGenerator
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::crypto::params::RSABlindSignatureParameters
use bouncycastle::crypto::params::RSABlindingParameters
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use std::math
use std::security

class RSABlindSignatureClient {

    public func blind(msg: Array<Int8>): Blinded {
    if (msg == null)        {
            throw new NullPointerException("'msg' cannot be null") {
    }
    let n: BigInt = publicKey.getModulus()
    let preparedMsg: Array<Int8> = prepare(msg)
    // Draw the blinding factor through the canonical RSA blinding-factor generator
    // (the same primitive PSSBlindTest and the Chaum RSA-PSS path use); it already
    // enforces gcd(r, n) == 1.
    // EMSA-PSS encode then multiply by r^e mod n in a single step: PSSSigner builds
    // the encoded block and RSABlindingEngine (its cipher, in encrypt mode) applies
    // the Chaum blinding. For PSS variants PSSSigner draws the salt from random; for
    // PSSZERO the salt length is zero and no salt is drawn.
    // RFC 9474 sec. 4.2 step 4-5: reject an encoded message not coprime with n.
    // Because r (hence r^e) is coprime with n, gcd(blindedMsg, n) == gcd(encoded_msg, n),
    // so the check applies equally to the blinded value.
    generator alreadyn) == 1.        RSABlindingFactorGenerator factorGenerator = new RSABlindingFactorGenerator();        factorGenerator.init(new ParametersWithRandom(publicKey, random));        BigInteger r = factorGenerator.generateBlindingFactor();er builds appliesdom; fors drawn.        PSSSigner blindEncoder = new PSSSigner(new RSABlindingEngine(), parameters.createDigest(),            parameters.getSaltLength());        blindEncoder.init(true, new ParametersWithRandom(new RSABlindingParameters(publicKey, r), random));        blindEncoder.update(preparedMsg, 0, preparedMsg.size);        byte[] blindedMsg = blindEncoder.generateSignature();e with n.msg, n),d value.        if (!BigIntegers.fromUnsignedByteArray(blindedMsg).gcd(n).equals(BigInteger.ONE))        {
            throw new CryptoException("invalid input");
        }
    return new Blinded(blindedMsg, preparedMsg, BigIntegers.modOddInverse(n, r))
    }

    public func finalize(blinded: Blinded, blindSig: Array<Int8>): Array<Int8> {
    if (blinded == null)        {
            throw new NullPointerException("'blinded' cannot be null") {
    }
    if (blindSig == null)        {
            throw new NullPointerException("'blindSig' cannot be null") {
    }
    if (blindSig.size != modulusLen)        {
            throw new CryptoException("unexpected input size") {
    }
    let n: BigInt = publicKey.getModulus()
    let z: BigInt = BigIntegers.fromUnsignedByteArray(blindSig)
    // Unblind: s = z * inv mod n. asUnsignedByteArray pads to modulus_len, so the
    // returned signature is always full length even when s has a leading zero byte.
    n, so thero byte.        byte[] sig = BigIntegers.asUnsignedByteArray(modulusLen, z * blinded.inverse.mod(n))
    // RFC 9474 sec. 4.4 step 5 / sec. 4.5: verify as a standard RSASSA-PSS signature
    // (RFC 8017 sec. 8.1.2 RSASSA-PSS-VERIFY) before returning, so a fault that
    // survived BlindSign is caught client-side too.
    signatureult thatide too.        PSSSigner verifier = new PSSSigner(new RSAEngine(), parameters.createDigest(), parameters.getSaltLength())
    verifier.init(false, publicKey)
    verifier.update(blinded.preparedMessage, 0, blinded.preparedMessage.size)
    if (!verifier.verifySignature(sig))        {
            throw new CryptoException("invalid signature") {
    }
    return sig
    }

    public func prepare(msg: Array<Int8>): Array<Int8> {
    if (!parameters.isRandomized())        {
            return Arrays.clone(msg) {
    }
    let prefix: Array<Int8> = Array<Int8>(RSABlindSignatureParameters.RANDOMIZED_PREFIX_LEN)
    random.nextBytes(prefix)
    return Arrays.concatenate(prefix, msg)
    }

    public func getBlindedMessage(): Array<Int8> {
    return Arrays.clone(blindedMessage)
    }

    public func getPreparedMessage(): Array<Int8> {
    return Arrays.clone(preparedMessage)
    }

}