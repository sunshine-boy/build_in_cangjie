// CertUtils.cj — 自动翻译
// 源: org.bouncycastle.cert.CertUtils
// 模块: bouncycastle::cert

use bouncycastle::asn1::ASN1BitString
use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1OutputStream
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::AttributeCertificate
use bouncycastle::asn1::x509::AttributeCertificateInfo
use bouncycastle::asn1::x509::Certificate
use bouncycastle::asn1::x509::CertificateList
use bouncycastle::asn1::x509::Extensions
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::TBSCertList
use bouncycastle::asn1::x509::TBSCertificate
use bouncycastle::operator::ContentSigner
use std::collection
use std::io

class CertUtils {

    static public func generateSig(signer: ContentSigner, tbsObj: ASN1Encodable): Array<Int8> {
    let sOut: OutputStream = signer.getOutputStream()
    let dOut: ASN1OutputStream = ASN1OutputStream.create(sOut, ASN1Encoding.DER)
    dOut.writeObject(tbsObj)
    sOut.close()
    return signer.getSignature()
    }

    static public func generateStructure(tbsCert: TBSCertificate, sigAlgId: AlgorithmIdentifier, signature: Array<Int8>): Certificate {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(tbsCert)
    v.append(sigAlgId)
    v.append(new DERBitString(signature))
    return Certificate.getInstance(new DERSequence(v))
    }

    static public func generateAttrStructure(attrInfo: AttributeCertificateInfo, sigAlgId: AlgorithmIdentifier, signature: Array<Int8>): AttributeCertificate {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(attrInfo)
    v.append(sigAlgId)
    v.append(new DERBitString(signature))
    return AttributeCertificate.getInstance(new DERSequence(v))
    }

    static public func generateCRLStructure(tbsCertList: TBSCertList, sigAlgId: AlgorithmIdentifier, signature: Array<Int8>): CertificateList {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(tbsCertList)
    v.append(sigAlgId)
    v.append(new DERBitString(signature))
    return CertificateList.getInstance(new DERSequence(v))
    }

}