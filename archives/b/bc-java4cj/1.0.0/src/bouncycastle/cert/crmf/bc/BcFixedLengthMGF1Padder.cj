// BcFixedLengthMGF1Padder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.bc.BcFixedLengthMGF1Padder
// 模块: bouncycastle::cert::crmf::bc

use bouncycastle::cert::crmf::EncryptedValuePadder
use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA1Digest
use bouncycastle::crypto::generators::MGF1BytesGenerator
use bouncycastle::crypto::params::MGFParameters
use std::security

class BcFixedLengthMGF1Padder {

    public func getPaddedData(data: Array<Int8>): Array<Int8> {
    let bytes: Array<Int8> = Array<Int8>(length)
    let seed: Array<Int8> = Array<Int8>(dig.getDigestSize())
    let mask: Array<Int8> = Array<Int8>(length - dig.getDigestSize())
    if (random == null)        {
            random = new SecureRandom() {
    }
    random.nextBytes(seed)
    let maskGen: MGF1BytesGenerator = MGF1BytesGenerator(dig)
    maskGen.init(new MGFParameters(seed))
    maskGen.generateBytes(mask, 0, mask.size)
    Array::copyOf(seed,  seed.size)
    Array::copyOf(data,  data.size)
    var i = seed.size + data.size + 1
    while (i != bytes.size) {
        bytes[i] = (byte)(1 + random.nextInt(255))
        i++
    }
    var i = 0
    while (i != mask.size) {
        bytes[i + seed.size] ^= mask[i]
        i++
    }
    return bytes
    }

    public func getUnpaddedData(paddedData: Array<Int8>): Array<Int8> {
    let seed: Array<Int8> = Array<Int8>(dig.getDigestSize())
    let mask: Array<Int8> = Array<Int8>(length - dig.getDigestSize())
    Array::copyOf(paddedData,  seed.size)
    let maskGen: MGF1BytesGenerator = MGF1BytesGenerator(dig)
    maskGen.init(new MGFParameters(seed))
    maskGen.generateBytes(mask, 0, mask.size)
    var i = 0
    while (i != mask.size) {
        paddedData[i + seed.size] ^= mask[i]
        i++
    }
    let end: Int64 = 0
    var i = paddedData.size - 1
    while (i != seed.size) {
        if (paddedData[i] == 0) {
            end = i;
                break
        }
        i--
    }
    if (end == 0)        {
            throw new IllegalStateException("bad padding in encoding") {
    }
    let data: Array<Int8> = Array<Int8>(end - seed.size)
    Array::copyOf(paddedData,  data.size)
    return data
    }

}