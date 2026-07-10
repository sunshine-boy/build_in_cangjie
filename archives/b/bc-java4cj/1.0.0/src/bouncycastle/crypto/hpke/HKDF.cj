// HKDF.cj — 自动翻译
// 源: org.bouncycastle.crypto.hpke.HKDF
// 模块: bouncycastle::crypto::hpke

use bouncycastle::crypto::Digest
use bouncycastle::crypto::digests::SHA256Digest
use bouncycastle::crypto::digests::SHA384Digest
use bouncycastle::crypto::digests::SHA512Digest
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::util::Arrays
use bouncycastle::util::Pack
use bouncycastle::util::Strings

class HKDF {

    public func LabeledExtract(salt: Array<Int8>, suiteID: Array<Int8>, label: String, ikm: Array<Int8>): Array<Int8> {
    if (salt == null) {
        salt = new byte[hashLength]
    }
    let labeledIKM: Array<Int8> = Arrays.concatenate(VERSION_LABEL, suiteID, getBytes(label), ikm)
    return kdf.extractPRK(salt, labeledIKM)
    }

    public func LabeledExpand(prk: Array<Int8>, suiteID: Array<Int8>, label: String, info: Array<Int8>, L: Int64): Array<Int8> {
    if (L > (1 << 16))        {
            throw new IllegalArgumentException("Expand length cannot be larger than 2^16") {
    }
    let labeledInfo: Array<Int8> = Arrays.concatenate(Pack.shortToBigEndian((short)L), VERSION_LABEL, suiteID,            getBytes(label))
    kdf.init(HKDFParameters.skipExtractParameters(prk, Arrays.concatenate(labeledInfo, info)))
    let rv: Array<Int8> = Array<Int8>(L)
    kdf.generateBytes(rv, 0, rv.size)
    return rv
    }

    public func Extract(salt: Array<Int8>, ikm: Array<Int8>): Array<Int8> {
    if (salt == null) {
        salt = new byte[hashLength]
    }
    return kdf.extractPRK(salt, ikm)
    }

    public func Expand(prk: Array<Int8>, info: Array<Int8>, L: Int64): Array<Int8> {
    if (L > (1 << 16))        {
            throw new IllegalArgumentException("Expand length cannot be larger than 2^16") {
    }
    kdf.init(HKDFParameters.skipExtractParameters(prk, info))
    let rv: Array<Int8> = Array<Int8>(L)
    kdf.generateBytes(rv, 0, rv.size)
    return rv
    }

    static public func getBytes(label: String): Array<Int8> {
    // * RFC 9180 seems silent about this conversion, but all given labels are ASCII anyway.
         *
         * NOTE: String#getBytes not reliable because it depends on the platform's default charset.
    // return Strings.toByteArray(label);
    }

}