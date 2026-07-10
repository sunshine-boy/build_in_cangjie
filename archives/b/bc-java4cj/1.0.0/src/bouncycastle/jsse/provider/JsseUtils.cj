// JsseUtils.cj — 自动翻译
// 源: org.bouncycastle.jsse.provider.JsseUtils
// 模块: bouncycastle::jsse::provider

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ocsp::OCSPResponse
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::jsse::BCSNIHostName
use bouncycastle::jsse::BCSNIMatcher
use bouncycastle::jsse::BCSNIServerName
use bouncycastle::jsse::BCStandardConstants
use bouncycastle::jsse::BCX509ExtendedTrustManager
use bouncycastle::jsse::BCX509Key
use bouncycastle::jsse::java::security::BCCryptoPrimitive
use bouncycastle::tls::AlertDescription
use bouncycastle::tls::AlertLevel
use bouncycastle::tls::Certificate
use bouncycastle::tls::CertificateEntry
use bouncycastle::tls::CertificateStatus
use bouncycastle::tls::CertificateStatusType
use bouncycastle::tls::ClientCertificateType
use bouncycastle::tls::ExtensionType
use bouncycastle::tls::IdentifierType
use bouncycastle::tls::KeyExchangeAlgorithm
use bouncycastle::tls::NamedGroup
use bouncycastle::tls::ProtocolName
use bouncycastle::tls::ProtocolVersion
use bouncycastle::tls::SecurityParameters
use bouncycastle::tls::ServerName
use bouncycastle::tls::SignatureAndHashAlgorithm
use bouncycastle::tls::TlsContext
use bouncycastle::tls::TlsCredentialedDecryptor
use bouncycastle::tls::TlsCredentialedSigner
use bouncycastle::tls::TlsUtils
use bouncycastle::tls::TrustedAuthority
use bouncycastle::tls::crypto::TlsCertificate
use bouncycastle::tls::crypto::TlsCryptoParameters
use bouncycastle::tls::crypto::impl::jcajce::JcaDefaultTlsCredentialedSigner
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCertificate
use bouncycastle::tls::crypto::impl::jcajce::JcaTlsCrypto
use bouncycastle::tls::crypto::impl::jcajce::JceDefaultTlsCredentialedDecryptor
use bouncycastle::util::encoders::Hex
use javax::security::auth::x500::X500Principal
use std::collection
use std::io
use std::security

class JsseUtils {

    static public func stripOuterChars(s: String, openChar: Rune, closeChar: Rune): String {
    if (s != null)        {
            int sLast = s.size - 1;
            if (sLast > 0 && s[0] == openChar && s[sLast] == closeChar)
            {
                return s.substring(1, sLast) {
        ;
            }
    }
    return s
    }

}