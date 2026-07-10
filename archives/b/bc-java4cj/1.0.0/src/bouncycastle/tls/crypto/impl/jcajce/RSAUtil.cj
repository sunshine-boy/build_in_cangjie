// RSAUtil.cj — 自动翻译
// 源: org.bouncycastle.tls.crypto.impl.jcajce.RSAUtil
// 模块: bouncycastle::tls::crypto::impl::jcajce

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::jcajce::util::JcaJceHelper
use bouncycastle::tls::crypto::CryptoHashAlgorithm
use bouncycastle::tls::crypto::TlsCryptoUtils
use std::io
use std::security

class RSAUtil {

    static public func getHashAlgorithmID(cryptoHashAlgorithm: Int64): AlgorithmIdentifier {
    match (cryptoHashAlgorithm)        {
        case CryptoHashAlgorithm.sha256:
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE);
        case CryptoHashAlgorithm.sha384:
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha384, DERNull.INSTANCE);
        case CryptoHashAlgorithm.sha512:
            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512, DERNull.INSTANCE) {
    }
    }

}