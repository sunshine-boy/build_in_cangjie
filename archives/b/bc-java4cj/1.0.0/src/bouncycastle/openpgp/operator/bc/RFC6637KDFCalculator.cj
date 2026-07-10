// RFC6637KDFCalculator.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.bc.RFC6637KDFCalculator
// 模块: bouncycastle::openpgp::operator::bc

use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::crypto::generators::HKDFBytesGenerator
use bouncycastle::crypto::params::HKDFParameters
use bouncycastle::math::ec::ECPoint
use bouncycastle::openpgp::PGPException
use bouncycastle::openpgp::operator::PGPDigestCalculator
use bouncycastle::util::Strings
use bouncycastle::util::encoders::Hex
use std::io

class RFC6637KDFCalculator {

    public func createKey(s: ECPoint, userKeyingMaterial: Array<Int8>): Array<Int8> {
    return createKey(s.getAffineXCoord().getEncoded(), userKeyingMaterial)
    }

    static public func KDF(digCalc: PGPDigestCalculator, ZB: Array<Int8>, keyLen: Int64, param: Array<Int8>): Array<Int8> {
    let dOut: OutputStream = digCalc.getOutputStream()
    dOut.write(0x00)
    dOut.write(0x00)
    dOut.write(0x00)
    dOut.write(0x01)
    dOut.write(ZB)
    dOut.write(param)
    let digest: Array<Int8> = digCalc.getDigest()
    let key: Array<Int8> = Array<Int8>(keyLen)
    Array::copyOf(digest,  key.size)
    return key
    }

    static public func getKeyLen(algID: Int64): Int64 {
    match (algID)        {
        case SymmetricKeyAlgorithmTags.AES_128:
        case SymmetricKeyAlgorithmTags.CAMELLIA_128:
            return 16;
        case SymmetricKeyAlgorithmTags.AES_192:
        case SymmetricKeyAlgorithmTags.CAMELLIA_192:
            return 24;
        case SymmetricKeyAlgorithmTags.AES_256:
        case SymmetricKeyAlgorithmTags.CAMELLIA_256:
            return 32;
        default:
            throw new PGPException("unknown symmetric algorithm ID: " + algID) {
    }
    }

}