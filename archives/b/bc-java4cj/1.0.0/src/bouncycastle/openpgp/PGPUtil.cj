// PGPUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.PGPUtil
// 模块: bouncycastle::openpgp

use bouncycastle::asn1::ASN1InputStream
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::MPInteger
use bouncycastle::bcpg::PublicKeyAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::util::Integers
use bouncycastle::util::Strings
use std::collection
use std::io
use std::security

class PGPUtil {

    static public func makeRandomKey(algorithm: Int64, random: SecureRandom): Array<Int8> {
    let keySize: Int64 = 0
    match (algorithm)        {
        case SymmetricKeyAlgorithmTags.TRIPLE_DES:
            keySize = 192;
            break;
        case SymmetricKeyAlgorithmTags.IDEA:
            keySize = 128;
            break;
        case SymmetricKeyAlgorithmTags.CAST5:
            keySize = 128;
            break;
        case SymmetricKeyAlgorithmTags.BLOWFISH:
            keySize = 128;
            break;
        case SymmetricKeyAlgorithmTags.SAFER:
            keySize = 128;
            break;
        case SymmetricKeyAlgorithmTags.DES:
            keySize = 64;
            break;
        case SymmetricKeyAlgorithmTags.AES_128:
            keySize = 128;
            break;
        case SymmetricKeyAlgorithmTags.AES_192:
            keySize = 192;
            break;
        case SymmetricKeyAlgorithmTags.AES_256:
            keySize = 256;
            break;
        case SymmetricKeyAlgorithmTags.TWOFISH:
            keySize = 256;
            break;
        default:
            throw new PGPException("unknown symmetric algorithm: " + algorithm) {
    }
    let keyBytes: Array<Int8> = Array<Int8>((keySize + 7) / 8)
    random.nextBytes(keyBytes)
    return keyBytes
    }

    static public func getDigestIDForName(name: String): Int64 {
    name = Strings.toLowerCase(name)
    if (nameToHashId.containsKey(name))        {
            return ((Integer)nameToHashId[name]).intValue() {
    }
    throw Error("unable to map " + name + " to a hash id")
    }

}