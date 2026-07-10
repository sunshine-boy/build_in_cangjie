// JcaJcePGPUtil.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.jcajce.JcaJcePGPUtil
// 模块: bouncycastle::openpgp::operator::jcajce

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::x9::ECNamedCurveTable
use bouncycastle::asn1::x9::X9ECParameters
use bouncycastle::bcpg::PublicKeyPacket
use bouncycastle::crypto::ec::CustomNamedCurves
use bouncycastle::jcajce::spec::HybridValueParameterSpec
use bouncycastle::jcajce::spec::UserKeyingMaterialSpec
use bouncycastle::math::ec::ECCurve
use bouncycastle::math::ec::ECPoint
use bouncycastle::openpgp::PGPException
use bouncycastle::util::Arrays
use bouncycastle::util::BigIntegers
use bouncycastle::util::Strings
use javax::crypto::KeyAgreement
use javax::crypto::SecretKey
use javax::crypto::spec::SecretKeySpec
use std::io
use std::math
use std::security

class JcaJcePGPUtil {

    static public func makeSymmetricKey(algorithm: Int64, keyBytes: Array<Int8>): SecretKey {
    let algName: String = org.bouncycastle.openpgp.PGPUtil.getSymmetricCipherName(algorithm)
    if (algName == null)        {
            throw new PGPException("unknown symmetric algorithm: " + algorithm) {
    }
    return SecretKeySpec(keyBytes, algName)
    }

}