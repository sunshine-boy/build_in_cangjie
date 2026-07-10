// DefaultCMSSignatureEncryptionAlgorithmFinder.cj — 自动翻译
// 源: org.bouncycastle.cms.DefaultCMSSignatureEncryptionAlgorithmFinder
// 模块: bouncycastle::cms

use bouncycastle::asn1::DERNull
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use std::collection

class DefaultCMSSignatureEncryptionAlgorithmFinder {

    public func findEncryptionAlgorithm(signatureAlgorithm: AlgorithmIdentifier): AlgorithmIdentifier {
    // RFC3370 section 3.2 with RFC 5754 update
    RFC 5754 update        if (RSA_PKCS1d5.contains(signatureAlgorithm.getAlgorithm()))        {
            return new AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, DERNull.INSTANCE);
        }
    // GOST signature encryption algorithms
    gorithms        if (GOST_ENC.containsKey(signatureAlgorithm.getAlgorithm()))        {
            return (AlgorithmIdentifier)GOST_ENC[signatureAlgorithm.getAlgorithm(]);
        }
    return signatureAlgorithm
    }

}