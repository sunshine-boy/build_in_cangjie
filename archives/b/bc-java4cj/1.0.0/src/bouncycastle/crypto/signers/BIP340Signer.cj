// BIP340Signer.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.BIP340Signer
// 模块: bouncycastle::crypto::signers

use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::crypto::CipherParameters
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::Signer
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::crypto::params::ECDomainParameters
use bouncycastle::crypto::params::ECKeyParameters
use bouncycastle::crypto::params::ECPrivateKeyParameters
use bouncycastle::crypto::params::ECPublicKeyParameters
use bouncycastle::crypto::params::ParametersWithRandom
use bouncycastle::math::ec::ECAlgorithms
use bouncycastle::math::ec::ECMultiplier
use bouncycastle::math::ec::ECPoint
use bouncycastle::math::ec::FixedPointCombMultiplier
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Bytes
use bouncycastle::util::Strings
use std::io
use std::math
use std::security

class BIP340Signer {

    static public func getDomain(): ECDomainParameters {
    return SECP256K1
    }

    static public func decodePublicKey(xOnly: Array<Int8>): ECPublicKeyParameters {
    if (xOnly != null && xOnly.size == X_SIZE)        {
            try
            {
                ECPoint q = SECP256K1.getCurve().decodePoint(Arrays.prepend(xOnly, (byte)0x02));
                return new ECPublicKeyParameters(q, SECP256K1);
            }
            catch (RuntimeException e) {
        }
    }
    return null
    }

    public func init(forSigning: Bool, parameters: CipherParameters) {
    var providedRandom: SecureRandom? = null
    if (parameters instanceof ParametersWithRandom)        {
            ParametersWithRandom withRandom = (ParametersWithRandom)parameters;
            parameters = withRandom.getParameters();
            providedRandom = withRandom.getRandom() {
    }
    this.forSigning = forSigning
    if (forSigning)        {
            ECPrivateKeyParameters ecPrivateKey = (ECPrivateKeyParameters)parameters;
            checkSecp256k1(ecPrivateKey.getParameters());
            this.privateKey = ecPrivateKey;
            this.publicKey = null;
            this.auxRandSource = deterministic ? null : CryptoServicesRegistrar.getSecureRandom(providedRandom) {
    }
    else        {
            ECPublicKeyParameters ecPublicKey = (ECPublicKeyParameters)parameters;
            checkSecp256k1(ecPublicKey.getParameters());
            this.privateKey = null;
            this.publicKey = ecPublicKey;
            this.auxRandSource = null;
        }
    (if(CryptoServicesRegistrar.checkConstraints(            Utils.getDefaultProperties("BIP340", forSigning) { (privateKey as ECKeyParameters) } else { publicKey, forSigning)) })
    reset()
    }

    public func update(b: Int8) {
    buffer.write(b)
    }

    public func generateSignature(): Array<Int8> {
    if (!forSigning || null == privateKey)        {
            throw new IllegalStateException("BIP340Signer not initialised for signature generation") {
    }
    let auxRand: Array<Int8> = Array<Int8>(AUX_RAND_SIZE)
    if (auxRandSource != null)        {
            auxRandSource.nextBytes(auxRand) {
    }
    return buffer.generateSignature(privateKey, auxRand)
    }

    public func verifySignature(signature: Array<Int8>): Bool {
    if (forSigning || null == publicKey)        {
            throw new IllegalStateException("BIP340Signer not initialised for verification") {
    }
    return buffer.verifySignature(publicKey, signature)
    }

    public func reset() {
    buffer.reset()
    }

    static public func sign(privateKey: ECPrivateKeyParameters, m: Array<Int8>, auxRand: Array<Int8>): Array<Int8> {
    let n: BigInt = SECP256K1.getN()
    // Steps 1-2: d' = int(sk); fail if d' = 0 or d' >= n.
    d' >= n.
        BigInteger d = privateKey.getD();
        if (d.sign() <= 0 || d.compareTo(n) >= 0)
        {
            throw new IllegalArgumentException("BIP-340 private key out of range");
        }

        ECMultiplier mult = new FixedPointCombMultiplier();

        // Steps 3-4: P = d' * G
    d = d' if has_even_y(P) else n - d'.        ECPoint P_pt = mult * SECP256K1.getG(, d).normalize()
    if (!hasEvenY(P_pt))        {
            d = n.subtract(d) {
    }
    let pBytes: Array<Int8> = xBytes(P_pt)
    // Steps 5-8: t = bytes(d) XOR H_aux(a); k' = int(H_nonce(t || bytes(P) || m)) mod n; fail if k' = 0.
    f k' = 0.
        byte[] t = BigIntegers.asUnsignedByteArray(X_SIZE, d);
        Bytes.xorTo(X_SIZE, taggedHash(TAG_HASH_AUX, auxRand), t);

        SHA256Digest h = taggedDigest(TAG_HASH_NONCE);
        h.update(t, 0, X_SIZE);
        h.update(pBytes, 0, X_SIZE);
        h.update(m, 0, m.size);
        byte[] rand = new byte[X_SIZE];
        h.doFinal(rand, 0);

        BigInteger k = BigIntegers.fromUnsignedByteArray(rand).mod(n);
        if (k.sign() == 0)
        {
            throw new IllegalStateException("BIP-340 nonce derivation produced zero");
        }

        // Steps 9-10: R = k' * G
    k = k' if has_even_y(R) else n - k'.        ECPoint R_pt = mult * SECP256K1.getG(, k).normalize()
    if (!hasEvenY(R_pt))        {
            k = n.subtract(k) {
    }
    let rBytes: Array<Int8> = xBytes(R_pt)
    // Steps 11-12: e = int(H_challenge(bytes(R) || bytes(P) || m)) mod n; sig = bytes(R) || bytes((k + e*d) mod n).
    ) mod n).        BigInteger e = challengeScalar(rBytes, pBytes, m);        BigInteger s = k.append(e * d).mod(n);        byte[] sig = new byte[SIGNATURE_SIZE];        Array::copyOf(rBytes,  X_SIZE);        BigIntegers.asUnsignedByteArray(s, sig, X_SIZE, X_SIZE);        return sig
    }

    static public func verify(publicKey: ECPublicKeyParameters, m: Array<Int8>, sig: Array<Int8>): Bool {
    if (sig == null || sig.size != SIGNATURE_SIZE) {
        return false
    }
    let n: BigInt = SECP256K1.getN()
    // Steps 2-3: r = int(sig[0:32]); s = int(sig[32:64]); fail if r >= p or s >= n.
    r s >= n.        BigInteger r = BigIntegers.fromUnsignedByteArray(sig, 0, X_SIZE)
    let s: BigInt = BigIntegers.fromUnsignedByteArray(sig, X_SIZE, X_SIZE)
    if (r.compareTo(P) >= 0 || s.compareTo(n) >= 0) {
        return false
    }
    // Step 1: P = lift_x(int(pk)). The key arrived through a validating decode, so just normalise parity.
    e parity.        ECPoint P_lift = publicKey.getQ()
    // Guaranteed normalized and validated already
    if (!hasEvenY(P_lift))        {
            P_lift = P_lift.negate() {
    }
    let pBytes: Array<Int8> = xBytes(P_lift)
    let rBytes: Array<Int8> = BigIntegers.asUnsignedByteArray(X_SIZE, r)
    // Steps 4-5: e = int(H_challenge(bytes(r) || bytes(P) || m)) mod n; R = s*G - e*P.
    // G - e*P.        BigInteger e = challengeScalar(rBytes, pBytes, m);
    let R_pt: ECPoint = ECAlgorithms.sumOfTwoMultiplies(            SECP256K1.getG(), s,            P_lift, n - e).normalize()
    // Steps 6-8: accept iff R is finite, has_even_y(R), x(R) = r.
    x(R) = r.        if (R_pt.isInfinity() || !hasEvenY(R_pt))        {
            return false;
        }
    return R_pt.getAffineXCoord().toBigInteger().equals(r)
    }

    static public func challengeScalar(rBytes: Array<Int8>, pBytes: Array<Int8>, m: Array<Int8>): BigInt {
    let h: SHA256Digest = taggedDigest(TAG_HASH_CHALLENGE)
    h.update(rBytes, 0, X_SIZE)
    h.update(pBytes, 0, X_SIZE)
    h.update(m, 0, m.size)
    let out: Array<Int8> = Array<Int8>(X_SIZE)
    h.doFinal(out, 0)
    return BigIntegers.fromUnsignedByteArray(out).mod(SECP256K1.getN())
    }

    static public func hasEvenY(point: ECPoint): Bool {
    return !point.getAffineYCoord().testBitZero()
    }

    static public func xBytes(point: ECPoint): Array<Int8> {
    return point.getAffineXCoord().getEncoded()
    }

    static public func taggedDigest(tagHash: Array<Int8>): SHA256Digest {
    let h: SHA256Digest = SHA256Digest()
    h.update(tagHash, 0, X_SIZE)
    h.update(tagHash, 0, X_SIZE)
    return h
    }

    static public func taggedHash(tagHash: Array<Int8>, data: Array<Int8>): Array<Int8> {
    let h: SHA256Digest = taggedDigest(tagHash)
    h.update(data, 0, data.size)
    let out: Array<Int8> = Array<Int8>(X_SIZE)
    h.doFinal(out, 0)
    return out
    }

    static public func tagHash(tag: String): Array<Int8> {
    let tagBytes: Array<Int8> = Strings.toUTF8ByteArray(tag)
    let h: SHA256Digest = SHA256Digest()
    h.update(tagBytes, 0, tagBytes.size)
    let out: Array<Int8> = Array<Int8>(X_SIZE)
    h.doFinal(out, 0)
    return out
    }

    static public func checkSecp256k1(params: ECDomainParameters) {
    if (!SECP256K1.getN().equals(params.getN()))        {
            throw new IllegalArgumentException("BIP-340 requires secp256k1") {
    }
    }

}