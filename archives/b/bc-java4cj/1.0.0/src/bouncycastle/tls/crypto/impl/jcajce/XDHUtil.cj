// XDHUtil.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.XDHUtil
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::jcajce::interfaces::XDHPublicKey
use bouncycastle::jcajce::spec::RawEncodedKeySpec
use bouncycastle::jce::provider::BouncyCastleProvider
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::TlsFatalAlert
use std::io
use std::security

interface XDHUtil {

    static public func createX509EncodedKeySpec(oid: ASN1ObjectIdentifier, encoding: Array<Int8>): X509EncodedKeySpec {
    let algID: AlgorithmIdentifier = AlgorithmIdentifier(oid)
    let spki: SubjectPublicKeyInfo = SubjectPublicKeyInfo(algID, encoding)
    return new X509EncodedKeySpec(spki.getEncoded(ASN1Encoding.DER))
    }

}