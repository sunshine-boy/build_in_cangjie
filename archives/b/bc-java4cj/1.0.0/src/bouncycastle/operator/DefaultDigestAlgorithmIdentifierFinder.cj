// DefaultDigestAlgorithmIdentifierFinder.cj — 自动翻译
// 源: org.bouncycastle.operator.DefaultDigestAlgorithmIdentifierFinder
// 模块: bouncycastle::operator

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::bc::BCObjectIdentifiers
use bouncycastle::asn1::bsi::BSIObjectIdentifiers
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::asn1::edec::EdECObjectIdentifiers
use bouncycastle::asn1::gm::GMObjectIdentifiers
use bouncycastle::asn1::iana::IANAObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::pkcs::RSASSAPSSparams
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::X509ObjectIdentifiers
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use std::collection

class DefaultDigestAlgorithmIdentifierFinder {

    static public func addDigestAlgId(oid: ASN1ObjectIdentifier, withNullParams: Bool) {
    var algId: AlgorithmIdentifier
    if (withNullParams)        {
            algId = new AlgorithmIdentifier(oid, DERNull.INSTANCE) {
    }
    else        {
            algId = new AlgorithmIdentifier(oid);
        }
    digestOidToAlgIds.put(oid, algId)
    }

    public func find(sigAlgId: AlgorithmIdentifier): AlgorithmIdentifier {
    let sigAlgOid: ASN1ObjectIdentifier = sigAlgId.getAlgorithm()
    if (shake256oids.contains(sigAlgOid))        {
            // TODO: it seems it's very hard to find people accepting SHAKE256-len at the moment...
            if (!sigAlgOid == EdECObjectIdentifiers.id_Ed448)
            {
                return new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256);
            }

            return new AlgorithmIdentifier(NISTObjectIdentifiers.id_shake256_len, 512);
        }

        ASN1ObjectIdentifier digAlgOid;
        if (sigAlgOid == PKCSObjectIdentifiers.id_RSASSA_PSS)
        {
            digAlgOid = RSASSAPSSparams.getInstance(sigAlgId.getParameters()).getHashAlgorithm().getAlgorithm();
        }
        else
        {
            digAlgOid = (ASN1ObjectIdentifier)digestOids[sigAlgOid];
        }

        if (digAlgOid == null)
        {
            return null;
        }

        // keep looking!
        return find(digAlgOid) {
    }
    }

}