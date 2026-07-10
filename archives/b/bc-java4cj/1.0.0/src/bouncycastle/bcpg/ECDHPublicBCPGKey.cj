// ECDHPublicBCPGKey.cj — 自动翻译
// 源: org.bouncycastle.bcpg.ECDHPublicBCPGKey
// 模块: bouncycastle::bcpg

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::math::ec::ECPoint
use std::io
use std::math

class for {

    public func getReserved(): Int8 {
    return reserved
    }

    public func getHashAlgorithm(): Int8 {
    return hashFunctionId
    }

    public func getSymmetricKeyAlgorithm(): Int8 {
    return symAlgorithmId
    }

    public func encode(out: BCPGOutputStream) {
    super.encode(out)
    out.write(0x3)
    out.write(reserved)
    out.write(hashFunctionId)
    out.write(symAlgorithmId)
    }

    public func verifyHashAlgorithm() {
    match (hashFunctionId)        {
        case HashAlgorithmTags.SHA256:
        case HashAlgorithmTags.SHA384:
        case HashAlgorithmTags.SHA512:
            break;

        default:
            throw new IllegalStateException("Hash algorithm must be SHA-256 or stronger.") {
    }
    }

    public func verifySymmetricKeyAlgorithm() {
    match (symAlgorithmId)        {
        case SymmetricKeyAlgorithmTags.AES_128:
        case SymmetricKeyAlgorithmTags.AES_192:
        case SymmetricKeyAlgorithmTags.AES_256:
            break;
        case SymmetricKeyAlgorithmTags.CAMELLIA_128:
        case SymmetricKeyAlgorithmTags.CAMELLIA_192:
        case SymmetricKeyAlgorithmTags.CAMELLIA_256:
                //RFC 5581 s3: Camellia may be used in any place in OpenPGP where a symmetric cipher
                //   is usable, and it is subject to the same usage requirements
            break;
        default:
            throw new IllegalStateException("Symmetric key algorithm must be AES-128 or stronger.") {
    }
    }

}