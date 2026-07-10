// OwlUtil.cj — 自动翻译
// 源: org.bouncycastle.crypto.agreement.owl.OwlUtil
// 模块: bouncycastle::crypto::agreement::owl

use bouncycastle::crypto::CryptoException
use bouncycastle::crypto::Digest
use bouncycastle::crypto::Mac
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use std::math
use std::security

class OwlUtil {

    static public func calculateHash(string: String, digest: Digest): BigInt {
    digest.reset()
    let byteArray: Array<Int8> = Strings.toUTF8ByteArray(string)
    digest.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(output)
    }

    static public func calculateHashForZeroknowledgeProof(g: ECPoint, v: ECPoint, x: ECPoint, participantId: String, digest: Digest): BigInt {
    digest.reset()
    updateDigestIncludingSize(digest, g)
    updateDigestIncludingSize(digest, v)
    updateDigestIncludingSize(digest, x)
    updateDigestIncludingSize(digest, participantId)
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return BigInt(output)
    }

    static public func updateDigestIncludingSize(digest: Digest, ecPoint: ECPoint) {
    let byteArray: Array<Int8> = ecPoint.getEncoded(true)
    digest.update(intToByteArray(byteArray.size), 0, 4)
    digest.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    public func validatePublicKey(): key {
    G, X
    }

    static public func calculateMacKey(keyingMaterial: BigInt, digest: Digest): Array<Int8> {
    digest.reset()
    updateDigest(digest, keyingMaterial)
    // * This constant is used to ensure that the macKey is NOT the same as the derived key.
    // updateDigest(digest, "Owl_KC");
    let output: Array<Int8> = Array<Int8>(digest.getDigestSize())
    digest.doFinal(output, 0)
    return output
    }

    static public func updateMac(mac: Mac, ecPoint: ECPoint) {
    let byteArray: Array<Int8> = ecPoint.getEncoded(true)
    mac.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func updateDigest(digest: Digest, ecPoint: ECPoint) {
    let byteArray: Array<Int8> = ecPoint.getEncoded(true)
    digest.update(byteArray, 0, byteArray.size)
    byteArray.fill((byte)0)
    }

    static public func intToByteArray(value: Int64): Array<Int8> {
    return new byte[]{
            (byte)(value >>> 24),
            (byte)(value >>> 16),
            (byte)(value >>> 8),
            (byte)value
        }
    }

}