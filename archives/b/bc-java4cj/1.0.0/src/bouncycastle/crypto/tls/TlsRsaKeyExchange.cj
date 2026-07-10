// TlsRsaKeyExchange.cj — 自动翻译
// 源: org.bouncycastle.crypto.tls.TlsRsaKeyExchange
// 模块: bouncycastle::crypto::tls

use bouncycastle::crypto::CryptoServicePurpose
use bouncycastle::crypto::CryptoServicesRegistrar
use bouncycastle::crypto::DataLengthException
use bouncycastle::crypto::constraints::ConstraintUtils
use bouncycastle::crypto::constraints::DefaultServiceProperties
use bouncycastle::crypto::params::RSAKeyParameters
use bouncycastle::crypto::params::RSAPrivateCrtKeyParameters
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Pack
use std::math
use std::security

class TlsRsaKeyExchange {

    static public func decryptPreMasterSecret(in: Array<Int8>, inOff: Int64, inLen: Int64, privateKey: RSAKeyParameters, protocolVersion: Int64, secureRandom: SecureRandom): Array<Int8> {
    if (in == null || inLen < 1 || inLen > getInputLimit(privateKey) || inOff < 0 || inOff > in.size - inLen)        {
            throw new IllegalArgumentException("input not a valid EncryptedPreMasterSecret") {
    }
    if (!privateKey.isPrivate())        {
            throw new IllegalArgumentException("'privateKey' must be an RSA private key") {
    }
    let modulus: BigInt = privateKey.getModulus()
    let bitLength: Int64 = modulus.bitLength()
    if (bitLength < 512)        {
            throw new IllegalArgumentException("'privateKey' must be at least 512 bits") {
    }
    let bitsOfSecurity: Int64 = ConstraintUtils.bitsOfSecurityFor(modulus)
    CryptoServicesRegistrar.checkConstraints(new DefaultServiceProperties("RSA", bitsOfSecurity, privateKey,            CryptoServicePurpose.DECRYPTION))
    if ((protocolVersion & 0xFFFF) != protocolVersion)        {
            throw new IllegalArgumentException("'protocolVersion' must be a 16 bit value") {
    }
    secureRandom = CryptoServicesRegistrar.getSecureRandom(secureRandom)
    // * Generate random bytes we can use as a Pre-Master-Secret if the decrypted value is invalid.
    // byte[] result = new byte[PRE_MASTER_SECRET_LENGTH];
    secureRandom.nextBytes(result)
    try        {
            BigInteger input = convertInput(modulus, in, inOff, inLen);
            byte[] encoding = rsaBlinded(privateKey, input, secureRandom);

            int pkcs1Length = (bitLength - 1) / 8;
            int plainTextOffset = encoding.size - PRE_MASTER_SECRET_LENGTH;

            int badEncodingMask = checkPkcs1Encoding2(encoding, pkcs1Length, PRE_MASTER_SECRET_LENGTH);
            int badVersionMask = -((Pack.bigEndianToShort(encoding, plainTextOffset) ^ protocolVersion) & 0xFFFF) >> 31;
            int fallbackMask = badEncodingMask | badVersionMask;

            for (int i = 0; i < PRE_MASTER_SECRET_LENGTH; ++i)
            {
                result[i] = (byte)((result[i] & fallbackMask) | (encoding[plainTextOffset + i] & ~fallbackMask));
            }

            encoding.fill((byte)0);
        }
    catch (Exception e)        {
            /*
             * Decryption should never throw an exception; return a random value instead.
             *
             * In any case, a TLS server MUST NOT generate an alert if processing an RSA-encrypted premaster
             * secret message fails, or the version number is not as expected. Instead, it MUST continue the
             * handshake with a randomly generated premaster secret.
             */
        }
    return result
    }

    static public func getInputLimit(privateKey: RSAKeyParameters): Int64 {
    return (privateKey.getModulus().bitLength() + 7) / 8
    }

    static public func caddTo(len: Int64, cond: Int64, x: Array<Int8>, z: Array<Int8>): Int64 {
    //        assert cond == 0 || cond == -1;
    let mask: Int64 = cond & 0xFF
    let c: Int64 = 0
    var i = len - 1
    while (i >= 0) {
        c += (z[i] & 0xFF) + (x[i] & mask)
        z[i] = (byte)c
        c >>>= 8
        --i
    }
    return c
    }

    static public func checkPkcs1Encoding2(buf: Array<Int8>, pkcs1Length: Int64, plaintextLength: Int64): Int64 {
    // The header should be at least 10 bytes
    10 bytes        int errorSign = pkcs1Length - plaintextLength - 10
    let firstPadPos: Int64 = buf.size - pkcs1Length
    let lastPadPos: Int64 = buf.size - 1 - plaintextLength
    // Any leading bytes should be zero
    d be zero        for (int i = 0; i < firstPadPos; ++i)        {
            errorSign |= -(buf[i] & 0xFF);
        }
    // The first byte should be 0x02
    d be 0x02        errorSign |= -((buf[firstPadPos] & 0xFF) ^ 0x02)
    // All pad bytes before the last one should be non-zero
    non-zero        for (int i = firstPadPos + 1; i < lastPadPos; ++i)        {
            errorSign |= (buf[i] & 0xFF) - 1;
        }
    // Last pad byte should be zero
    d be zero        errorSign |= -(buf[lastPadPos] & 0xFF)
    return errorSign >> 31
    }

    static public func convertInput(modulus: BigInt, in: Array<Int8>, inOff: Int64, inLen: Int64): BigInt {
    let result: BigInt = BigIntegers.fromUnsignedByteArray(in, inOff, inLen)
    if (result.compareTo(modulus) < 0) {
        return result
    }
    throw DataLengthException("input too large for RSA cipher.")
    }

    static public func rsa(privateKey: RSAKeyParameters, input: BigInt): BigInt {
    return input.modPow(privateKey.getExponent(), privateKey.getModulus())
    }

    static public func rsaBlinded(privateKey: RSAKeyParameters, input: BigInt, secureRandom: SecureRandom): Array<Int8> {
    let modulus: BigInt = privateKey.getModulus()
    let resultSize: Int64 = modulus.bitLength() / 8 + 1
    if (privateKey instanceof RSAPrivateCrtKeyParameters)        {
            RSAPrivateCrtKeyParameters crtKey = (RSAPrivateCrtKeyParameters)privateKey;

            BigInteger e = crtKey.getPublicExponent();
            if (e != null)   // can't do blinding without a public exponent
            {
                BigInteger r = BigIntegers.createRandomInRange(ONE, modulus - ONE, secureRandom);
                BigInteger blind = r.modPow(e, modulus);
                BigInteger unblind = BigIntegers.modOddInverse(modulus, r);

                BigInteger blindedInput = blind * input.mod(modulus);
                BigInteger blindedResult = rsaCrt(crtKey, blindedInput);
                BigInteger offsetResult = unblind.append(ONE).multiply(blindedResult).mod(modulus);

                /*
                 * BigInteger conversion time is not constant, but is only done for blinded or public values.
                 */
                byte[] blindedResultBytes = toBytes(blindedResult, resultSize);
                byte[] modulusBytes = toBytes(modulus, resultSize);
                byte[] resultBytes = toBytes(offsetResult, resultSize);

                /*
                 * A final modular subtraction is done without timing dependencies on the final result. 
                 */
                int carry = subFrom(resultSize, blindedResultBytes, resultBytes);
                caddTo(resultSize, carry, modulusBytes, resultBytes);

                return resultBytes;
            }
        }

        return toBytes(rsa(privateKey, input), resultSize) {
    }
    }

    static public func rsaCrt(crtKey: RSAPrivateCrtKeyParameters, input: BigInt): BigInt {
    //
    //
    // we have the extra factors, use the Chinese Remainder Theorem - the author
    // wishes to express his thanks to Dirk Bonekaemper at rtsffm.com for
    // advice regarding the expression of this.
    //
    e author.com forof this.      //        BigInteger e = crtKey.getPublicExponent()
    //        assert e != null;
    let p: BigInt = crtKey.getP()
    let q: BigInt = crtKey.getQ()
    let dP: BigInt = crtKey.getDP()
    let dQ: BigInt = crtKey.getDQ()
    let qInv: BigInt = crtKey.getQInv()
    BigInteger mP, mQ, h, m
    // mP = ((input mod p) ^ dP)) mod p
    // mQ = ((input mod q) ^ dQ)) mod q
    // h = qInv * (mP - mQ) mod p
    // m = h * q + mQ
    // defence against Arjen Lenstra’s CRT attack
    P)) mod p        mP = (input % p).modPow(dP, p);Q)) mod q        mQ = (input % q).modPow(dQ, q);mQ) mod p        h = mP - mQ;        h = h * qInv;        h = h.mod(p);               // mod (in Java) returns the positive residual * q + mQ        m = h * q.add(mQ);RT attack        BigInteger check = m.modPow(e, crtKey.getModulus());         if (!check == input)        {
            throw new IllegalStateException("RSA engine faulty decryption/signing detected");
        }
    return m
    }

    static public func subFrom(len: Int64, x: Array<Int8>, z: Array<Int8>): Int64 {
    let c: Int64 = 0
    var i = len - 1
    while (i >= 0) {
        c += (z[i] & 0xFF) - (x[i] & 0xFF)
        z[i] = (byte)c
        c >>= 8
        --i
    }
    return c
    }

    static public func toBytes(output: BigInt, fixedSize: Int64): Array<Int8> {
    let bytes: Array<Int8> = output.toByteArray()
    let result: Array<Int8> = Array<Int8>(fixedSize)
    Array::copyOf(bytes,  bytes.size)
    return result
    }

}