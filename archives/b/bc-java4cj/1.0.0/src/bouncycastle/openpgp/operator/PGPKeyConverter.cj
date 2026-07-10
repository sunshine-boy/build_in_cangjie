// PGPKeyConverter.cj — 自动翻译
// 源: org.bouncycastle.openpgp.operator.PGPKeyConverter
// 模块: bouncycastle::openpgp::operator

use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::cryptlib::CryptlibObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::pkcs::PrivateKeyInfo
use bouncycastle::asn1::sec::SECObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::bcpg::HashAlgorithmTags
use bouncycastle::bcpg::SymmetricKeyAlgorithmTags
use bouncycastle::openpgp::PGPAlgorithmParameters
use bouncycastle::openpgp::PGPKdfParameters
use bouncycastle::util::BigIntegers
use std::io
use std::math

class PGPKeyConverter {

    public func implGetKdfParameters(curveID: ASN1ObjectIdentifier, algorithmParameters: PGPAlgorithmParameters): PGPKdfParameters {
    if (null == algorithmParameters)        {
            if (curveID == SECObjectIdentifiers.secp256r1 || curveID == TeleTrusTObjectIdentifiers.brainpoolP256r1
                || curveID == CryptlibObjectIdentifiers.curvey25519 || curveID == EdECObjectIdentifiers.id_X25519)
            {
                return new PGPKdfParameters(HashAlgorithmTags.SHA256, SymmetricKeyAlgorithmTags.AES_128);
            }
            else if (curveID == SECObjectIdentifiers.secp384r1 || curveID == TeleTrusTObjectIdentifiers.brainpoolP384r1)
            {
                return new PGPKdfParameters(HashAlgorithmTags.SHA384, SymmetricKeyAlgorithmTags.AES_192);
            }
            else if (curveID == SECObjectIdentifiers.secp521r1 || curveID == TeleTrusTObjectIdentifiers.brainpoolP512r1
                || curveID == EdECObjectIdentifiers.id_X448)
            {
                return new PGPKdfParameters(HashAlgorithmTags.SHA512, SymmetricKeyAlgorithmTags.AES_256);
            }
            else
            {
                throw new IllegalArgumentException("unknown curve") {
        ;
            }
    }
    return (algorithmParameters as PGPKdfParameters)
    }

    public func getPrivateKeyInfo(algorithm: ASN1ObjectIdentifier, keySize: Int64, key: Array<Int8>): PrivateKeyInfo {
    return (new PrivateKeyInfo(new AlgorithmIdentifier(algorithm),            new DEROctetString(BigIntegers.asUnsignedByteArray(keySize, BigInt(1, key)))))
    }

}