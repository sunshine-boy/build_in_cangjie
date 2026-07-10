// PKCS8Generator.cj — 自动翻译
// 源: org.bouncycastle.openssl.PKCS8Generator
// 模块: bouncycastle::openssl

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::pkcs::EncryptedPrivateKeyInfo
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::OutputEncryptor
use bouncycastle::util::io::pem::PemGenerationException
use bouncycastle::util::io::pem::PemObject
use bouncycastle::util::io::pem::PemObjectGenerator
use std::io

class PKCS8Generator {

    public func generate(): PemObject {
    if (outputEncryptor != null)        {
            return generate(key, outputEncryptor) {
    }
    else        {
            return generate(key, null);
        }
    }

}