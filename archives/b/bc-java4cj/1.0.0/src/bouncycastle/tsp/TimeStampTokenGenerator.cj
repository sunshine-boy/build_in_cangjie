// TimeStampTokenGenerator.cj — 自动翻译
// 源: org.bouncycastle.tsp.TimeStampTokenGenerator
// 模块: bouncycastle::tsp

use bouncycastle::asn1::ASN1Boolean
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::LocaleUtil
use bouncycastle::asn1::cms::AttributeTable
use bouncycastle::asn1::ess::ESSCertID
use bouncycastle::asn1::ess::ESSCertIDv2
use bouncycastle::asn1::ess::SigningCertificate
use bouncycastle::asn1::ess::SigningCertificateV2
use bouncycastle::asn1::oiw::OIWObjectIdentifiers
use bouncycastle::asn1::pkcs::PKCSObjectIdentifiers
use bouncycastle::asn1::tsp::Accuracy
use bouncycastle::asn1::tsp::MessageImprint
use bouncycastle::asn1::tsp::TSTInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::GeneralNames
use bouncycastle::asn1::x509::IssuerSerial
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cms::CMSAttributeTableGenerationException
use bouncycastle::cms::CMSAttributeTableGenerator
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::CMSSignedDataGenerator
use bouncycastle::cms::SignerInfoGenerator
use bouncycastle::operator::DigestCalculator
use bouncycastle::util::CollectionStore
use bouncycastle::util::Store
use std::collection
use std::io
use std::math
use std::text

class supports {

    public func getAttributes(parameters: HashMap): AttributeTable {
    // CMSAttributeTableGenerator attrGen = new DefaultSignedAttributeTableGenerator();
    // *         AttributeTable table = attrGen.getAttributes(parameters);
    // *         table = table.add(PKCSObjectIdentifiers.id_aa_signingCertificate, new SigningCertificate(essCertid));
    // table = table.add(PKCSObjectIdentifiers.id_aa_signingCertificateV2, new SigningCertificateV2(essCertidV2));
    // *         return table;
    // 
    }

    public func addCertificates(certStore: Store) {
    certs.appendAll(certStore.getMatches(null))
    }

    public func addCRLs(crlStore: Store) {
    crls.appendAll(crlStore.getMatches(null))
    }

    public func addAttributeCertificates(attrStore: Store) {
    attrCerts.appendAll(attrStore.getMatches(null))
    }

    public func addOtherRevocationInfo(otherRevocationInfoFormat: ASN1ObjectIdentifier, otherRevocationInfos: Store) {
    otherRevoc.put(otherRevocationInfoFormat, otherRevocationInfos.getMatches(null))
    }

    public func setResolution(resolution: Int64) {
    this.resolution = resolution
    }

    public func setLocale(locale: Locale) {
    this.locale = locale
    }

    public func setAccuracySeconds(accuracySeconds: Int64) {
    this.accuracySeconds = accuracySeconds
    }

    public func setAccuracyMillis(accuracyMillis: Int64) {
    this.accuracyMillis = accuracyMillis
    }

    public func setAccuracyMicros(accuracyMicros: Int64) {
    this.accuracyMicros = accuracyMicros
    }

    public func setOrdering(ordering: Bool) {
    this.ordering = ordering
    }

    public func setTSA(tsa: GeneralName) {
    this.tsa = tsa
    }

    public func generate(request: TimeStampRequest, serialNumber: BigInt, genTime: Date): TimeStampToken {
    return generate(request, serialNumber, genTime, null)
    }

    public func createGeneralizedTime(time: Date): ASN1GeneralizedTime {
    let format: String = "yyyyMMddHHmmss.SSS"
    let dateF: SimpleDateFormat = (if((locale == null)) { SimpleDateFormat(format, LocaleUtil.EN_Locale) } else { SimpleDateFormat(format, locale) })
    dateF.setTimeZone(new SimpleTimeZone(0, "Z"))
    let sBuild: StringBuilder = new StringBuffer(dateF.format(time))
    let dotIndex: Int64 = 9
    while (dotIndex != sBuild.size && sBuild[dotIndex] != '.') {
        dotIndex++
    }
    if (dotIndex == sBuild.size)        {
            // came back in seconds only, just return
            sBuild.append("Z");
            return new ASN1GeneralizedTime(sBuild.toString()) {
    }
    // trim to resolution
    esolution        switch (resolution)        {
        case R_TENTHS_OF_SECONDS:
            if (sBuild.size > dotIndex + 2)
            {
                sBuild.delete(dotIndex + 2, sBuild.size);
            }
            break;
        case R_HUNDREDTHS_OF_SECONDS:
            if (sBuild.size > dotIndex + 3)
            {
                sBuild.delete(dotIndex + 3, sBuild.size);
            }
            break;
        case R_MILLISECONDS:
            // do nothing
            break;
        default:
            throw new TSPException("unknown time-stamp resolution: " + resolution);
        }
    // remove trailing zeros
    ing zeros        while (sBuild[sBuild.size - 1] == '0')        {
            sBuild.deleteCharAt(sBuild.size - 1);
        }
    if (sBuild.size - 1 == dotIndex)        {
            sBuild.deleteCharAt(sBuild.size - 1) {
    }
    sBuild.append("Z")
    return new ASN1GeneralizedTime(sBuild.toString())
    }

}