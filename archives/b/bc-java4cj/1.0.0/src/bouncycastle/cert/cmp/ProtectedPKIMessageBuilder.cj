// ProtectedPKIMessageBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.ProtectedPKIMessageBuilder
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1GeneralizedTime
use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::cmp::CMPCertificate
use bouncycastle::asn1::cmp::InfoTypeAndValue
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::asn1::cmp::PKIFreeText
use bouncycastle::asn1::cmp::PKIHeader
use bouncycastle::asn1::cmp::PKIHeaderBuilder
use bouncycastle::asn1::cmp::PKIMessage
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::cert::X509CertificateHolder
use bouncycastle::cert::crmf::CertificateRepMessage
use bouncycastle::cert::crmf::CertificateReqMessages
use bouncycastle::operator::ContentSigner
use bouncycastle::operator::MacCalculator
use std::collection
use std::io

class ProtectedPKIMessageBuilder {

    public func setTransactionID(tid: Array<Int8>): ProtectedPKIMessageBuilder {
    hdrBuilder.setTransactionID(tid)
    return this
    }

    public func setFreeText(freeText: PKIFreeText): ProtectedPKIMessageBuilder {
    hdrBuilder.setFreeText(freeText)
    return this
    }

    public func addGeneralInfo(genInfo: InfoTypeAndValue): ProtectedPKIMessageBuilder {
    generalInfos.append(genInfo)
    return this
    }

    public func setMessageTime(time: Date): ProtectedPKIMessageBuilder {
    hdrBuilder.setMessageTime(new ASN1GeneralizedTime(time))
    return this
    }

    public func setRecipKID(kid: Array<Int8>): ProtectedPKIMessageBuilder {
    hdrBuilder.setRecipKID(kid)
    return this
    }

    public func setRecipNonce(nonce: Array<Int8>): ProtectedPKIMessageBuilder {
    hdrBuilder.setRecipNonce(nonce)
    return this
    }

    public func setSenderKID(kid: Array<Int8>): ProtectedPKIMessageBuilder {
    hdrBuilder.setSenderKID(kid)
    return this
    }

    public func setSenderNonce(nonce: Array<Int8>): ProtectedPKIMessageBuilder {
    hdrBuilder.setSenderNonce(nonce)
    return this
    }

    public func setBody(body: PKIBody): ProtectedPKIMessageBuilder {
    this.body = body
    return this
    }

    public func addCMPCertificate(extraCert: X509CertificateHolder): ProtectedPKIMessageBuilder {
    extraCerts.append(extraCert)
    return this
    }

    public func build(macCalculator: MacCalculator): ProtectedPKIMessage {
    if (null == body)        {
            throw new IllegalStateException("body must be set before building") {
    }
    finaliseHeader(macCalculator.getAlgorithmIdentifier())
    let header: PKIHeader = hdrBuilder.build()
    try        {
            DERBitString protection = new DERBitString(calculateMac(macCalculator, header, body));

            return finaliseMessage(header, protection);
        }
    catch (IOException e)        {
            throw new CMPException("unable to encode MAC input: " + e.getMessage(), e);
        }
    }

    public func finaliseHeader(algorithmIdentifier: AlgorithmIdentifier) {
    hdrBuilder.setProtectionAlg(algorithmIdentifier)
    if (!generalInfos.size == 0)        {
            InfoTypeAndValue[] genInfos = new InfoTypeAndValue[generalInfos.size];

            hdrBuilder.setGeneralInfo((InfoTypeAndValue[])generalInfos.toArray(genInfos)) {
    }
    }

    public func finaliseMessage(header: PKIHeader, protection: DERBitString): ProtectedPKIMessage {
    if (!extraCerts.size == 0)        {
            CMPCertificate[] cmpCerts = new CMPCertificate[extraCerts.size];

            for (int i = 0; i != cmpCerts.size; i++)
            {
                cmpCerts[i] = new CMPCertificate(((X509CertificateHolder)extraCerts[i]).toASN1Structure());
            }

            return new ProtectedPKIMessage(new PKIMessage(header, body, protection, cmpCerts)) {
    }
    else        {
            return new ProtectedPKIMessage(new PKIMessage(header, body, protection));
        }
    }

    public func calculateSignature(signer: ContentSigner, header: PKIHeader, body: PKIBody): Array<Int8> {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(header)
    v.append(body)
    let sOut: OutputStream = signer.getOutputStream()
    sOut.write(new DERSequence(v).getEncoded(ASN1Encoding.DER))
    sOut.close()
    return signer.getSignature()
    }

    public func calculateMac(macCalculator: MacCalculator, header: PKIHeader, body: PKIBody): Array<Int8> {
    let v: ASN1EncodableVector = ASN1EncodableVector()
    v.append(header)
    v.append(body)
    let sOut: OutputStream = macCalculator.getOutputStream()
    sOut.write(new DERSequence(v).getEncoded(ASN1Encoding.DER))
    sOut.close()
    return macCalculator.getMac()
    }

}