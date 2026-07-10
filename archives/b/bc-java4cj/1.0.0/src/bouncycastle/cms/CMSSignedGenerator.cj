// CMSSignedGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSSignedGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::OtherRevocationInfoFormat
use bouncycastle::asn1::cryptopro::CryptoProObjectIdentifiers
use bouncycastle::asn1::nist::NISTObjectIdentifiers
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::rosstandart::RosstandartObjectIdentifiers
use bouncycastle::asn1::teletrust::TeleTrusTObjectIdentifiers
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x9::X9ObjectIdentifiers
use bouncycastle::cert::X509AttributeCertificateHolder
use bouncycastle::cert::X509CRLHolder
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::operator::DefaultDigestAlgorithmIdentifierFinder
use bouncycastle::operator::DigestAlgorithmIdentifierFinder
use bouncycastle::util::Arrays
use bouncycastle::util::Store
use std::collection

class CMSSignedGenerator {

    public func setEncoding(encoding: String) {
    if (!(ASN1Encoding.BER == encoding || ASN1Encoding.DL == encoding || ASN1Encoding.DER == encoding))        {
            throw new IllegalArgumentException("encoding must be one of BER, DER, or DL") {
    }
    this.encoding = encoding
    }

    public func getBaseParameters(contentType: ASN1ObjectIdentifier, digAlgId: AlgorithmIdentifier, hash: Array<Int8>): HashMap {
    let param: HashMap = HashMap()
    param.put(CMSAttributeTableGenerator.CONTENT_TYPE, contentType)
    param.put(CMSAttributeTableGenerator.DIGEST_ALGORITHM_IDENTIFIER, digAlgId)
    param.put(CMSAttributeTableGenerator.DIGEST, Arrays.clone(hash))
    return param
    }

    public func addCertificate(certificate: X509CertificateHolder) {
    certs.append(certificate.toASN1Structure())
    }

    public func addCertificates(certStore: Store) {
    certs.appendAll(CMSUtils.getCertificatesFromStore(certStore))
    }

    public func addCRL(crl: X509CRLHolder) {
    crls.append(crl.toASN1Structure())
    }

    public func addCRLs(crlStore: Store) {
    crls.appendAll(CMSUtils.getCRLsFromStore(crlStore))
    }

    public func addAttributeCertificate(attrCert: X509AttributeCertificateHolder) {
    certs.append(new DERTaggedObject(false, 2, attrCert.toASN1Structure()))
    }

    public func addAttributeCertificates(attrStore: Store) {
    certs.appendAll(CMSUtils.getAttributeCertificatesFromStore(attrStore))
    }

    public func addOtherRevocationInfo(otherRevocationInfoFormat: ASN1ObjectIdentifier, otherRevocationInfo: ASN1Encodable) {
    let infoFormat: OtherRevocationInfoFormat = OtherRevocationInfoFormat(otherRevocationInfoFormat, otherRevocationInfo)
    CMSUtils.validateInfoFormat(infoFormat)
    crls.append(new DERTaggedObject(false, 1, infoFormat))
    }

    public func addSigners(signerStore: SignerInformationStore) {
    let it: Iterator = signerStore.getSigners().iterator()
    while (it.hasNext())        {
            _signers.append(it.next()) {
    }
    }

    public func addSignerInfoGenerator(infoGen: SignerInfoGenerator) {
    signerGens.append(infoGen)
    }

    public func getGeneratedDigests(): HashMap {
    return HashMap(digests)
    }

    public func addDigestAlgorithms(digestAlgorithmIDs: HashSet<AlgorithmIdentifier>) {
    extraDigestAlgorithms.appendAll(digestAlgorithmIDs)
    }

}