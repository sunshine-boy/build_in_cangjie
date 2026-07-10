// BC15EdDSAPublicKey.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.edec.BC15EdDSAPublicKey
// 模块: bouncycastle::jcajce::provider::asymmetric::edec

use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::crypto::params::AsymmetricKeyParameter
use bouncycastle::crypto::params::Ed448PublicKeyParameters
use bouncycastle::util::Arrays
use std::math
use std::security

interface BC15EdDSAPublicKey {

    public func getPoint(): EdECPoint {
    let keyData: Array<Int8> = getPointEncoding()
    Arrays.reverseInPlace(keyData)
    let xOdd: Bool = (keyData[0] & 0x80) != 0
    keyData[0] &= 0x7f
    return new EdECPoint(xOdd, BigInt(1, keyData))
    }

    public func getParams(): NamedParameterSpec {
    if ((eddsaPublicKey is Ed448PublicKeyParameters)) {
        return NamedParameterSpec.ED448
    }
    else        {
            return NamedParameterSpec.ED25519;
        }
    }

}