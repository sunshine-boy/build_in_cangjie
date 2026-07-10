// DefaultSecretKeySizeProvider.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultSecretKeySizeProvider
// 模块: bouncycastle::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::kisa::KISAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::ntt::NTTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::util::Integers
use std::collection

class DefaultSecretKeySizeProvider {

    public func getKeySize(algorithmIdentifier: AlgorithmIdentifier): Int64 {
    let keySize: Int64 = getKeySize(algorithmIdentifier.getAlgorithm())
    // just need the OID
    d the OID        if (keySize > 0)        {
            return keySize;
        }
    // TODO: support OID/Parameter key sizes (e.g. RC2).
    .g. RC2).        return -1
    }

}