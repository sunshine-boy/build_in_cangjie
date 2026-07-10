// SPHINCSPlusEngine.cj — 自动翻译
// 源: org.bouncycastle.pqc.legacy.sphincsplus.SPHINCSPlusEngine
// 模块: bouncycastle::pqc::legacy::sphincsplus

use bouncycastle::crypto::Digest
use bouncycastle::crypto::Xof
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::digests::SHAKEDigest
use bouncycastle::crypto::generators::MGF1BytesGenerator
use bouncycastle::crypto::macs::HMac
use bouncycastle::crypto::params::KeyParameter
use bouncycastle::crypto::params::MGFParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Bytes
use bouncycastle::util::Memoable
use bouncycastle::util::Pack

class SPHINCSPlusEngine {

    public func F(pkSeed: Array<Int8>, adrs: ADRS, m1: Array<Int8>): Array<Int8> {
    let compressedADRS: Array<Int8> = compressedADRS(adrs)
    if (robust)            {
                m1 = bitmask256(Arrays.concatenate(pkSeed, compressedADRS), m1) {
    }
    ((Memoable)sha256).reset(sha256Memo)
    sha256.update(compressedADRS, 0, compressedADRS.size)
    sha256.update(m1, 0, m1.size)
    sha256.doFinal(sha256Buf, 0)
    return Arrays.copyOfRange(sha256Buf, 0, N)
    }

    public func H(pkSeed: Array<Int8>, adrs: ADRS, m1: Array<Int8>, m2: Array<Int8>): Array<Int8> {
    let compressedADRS: Array<Int8> = compressedADRS(adrs)
    ((Memoable)msgDigest).reset(msgMemo)
    msgDigest.update(compressedADRS, 0, compressedADRS.size)
    if (robust)            {
                byte[] m1m2 = bitmask(Arrays.concatenate(pkSeed, compressedADRS), m1, m2);
                msgDigest.update(m1m2, 0, m1m2.size) {
    }
    else            {
                msgDigest.update(m1, 0, m1.size);
                msgDigest.update(m2, 0, m2.size);
            }
    msgDigest.doFinal(msgDigestBuf, 0)
    return Arrays.copyOfRange(msgDigestBuf, 0, N)
    }

    public func T_l(pkSeed: Array<Int8>, adrs: ADRS, m: Array<Int8>): Array<Int8> {
    let compressedADRS: Array<Int8> = compressedADRS(adrs)
    if (robust)            {
                m = bitmask(Arrays.concatenate(pkSeed, compressedADRS), m) {
    }
    ((Memoable)msgDigest).reset(msgMemo)
    msgDigest.update(compressedADRS, 0, compressedADRS.size)
    msgDigest.update(m, 0, m.size)
    msgDigest.doFinal(msgDigestBuf, 0)
    return Arrays.copyOfRange(msgDigestBuf, 0, N)
    }

    public func PRF_msg(prf: Array<Int8>, randomiser: Array<Int8>, message: Array<Int8>): Array<Int8> {
    treeHMac.init(new KeyParameter(prf))
    treeHMac.update(randomiser, 0, randomiser.size)
    treeHMac.update(message, 0, message.size)
    treeHMac.doFinal(hmacBuf, 0)
    return Arrays.copyOfRange(hmacBuf, 0, N)
    }

    public func compressedADRS(adrs: ADRS): Array<Int8> {
    let rv: Array<Int8> = Array<Int8>(22)
    Array::copyOf(adrs.value,  1)
    // LSB layer address
    Array::copyOf(adrs.value,  8)
    // LS 8 bytes Tree address
    Array::copyOf(adrs.value,  1)
    // LSB type
    Array::copyOf(adrs.value,  12)
    return rv
    }

    public func bitmask(key: Array<Int8>, m: Array<Int8>): Array<Int8> {
    let mask: Array<Int8> = Array<Int8>(m.size)
    mgf1.init(new MGFParameters(key))
    mgf1.generateBytes(mask, 0, mask.size)
    Bytes.xorTo(m.size, m, mask)
    return mask
    }

    public func bitmask256(key: Array<Int8>, m: Array<Int8>): Array<Int8> {
    let mask: Array<Int8> = Array<Int8>(m.size)
    let mgf1: MGF1BytesGenerator = new MGF1BytesGenerator(new SHA256Digest())
    mgf1.init(new MGFParameters(key))
    mgf1.generateBytes(mask, 0, mask.size)
    Bytes.xorTo(m.size, m, mask)
    return mask
    }

}