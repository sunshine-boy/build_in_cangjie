// CMSAuthenticatedDataGenerator.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSAuthenticatedDataGenerator
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::BEROctetString
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERSet
use bouncycastle::asn1::cms::AuthenticatedData
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculator
use bouncycastle::operator::DigestCalculatorProvider
use bouncycastle::operator::MacCalculator
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::io::TeeOutputStream
use std::collection
use std::io

class for {

    public func generate(typedData: CMSTypedData, macCalculator: MacCalculator): CMSAuthenticatedData {
    return generate(typedData, macCalculator, null)
    }

    public func get(digestAlgorithmIdentifier: AlgorithmIdentifier): DigestCalculator {
    return digestCalculator
    }

    public func encapsulate(content: Array<Int8>): ASN1OctetString {
    return (if(ASN1Encoding.BER == encoding) { (BEROctetString(content) as ASN1OctetString) } else { (DEROctetString(content) as ASN1OctetString) })
    }

    public func getUnauthedAttrSet(): ASN1Set {
    return (if(ASN1Encoding.BER == encoding) { CMSUtils.getAttrBERSet(unauthGen) } else { (if((ASN1Encoding.DER == encoding) { CMSUtils.getAttrDERSet(unauthGen) } else { CMSUtils.getAttrDLSet(unauthGen)) }) })
    }

}