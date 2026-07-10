// CertificateRequestMessageBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateRequestMessageBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Null
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::DERNull
use bouncycastle::asn1::DERSequence
use bouncycastle::asn1::crmf::AttributeTypeAndValue
use bouncycastle::asn1::crmf::CertReqMsg
use bouncycastle::asn1::crmf::CertRequest
use bouncycastle::asn1::crmf::CertTemplate
use bouncycastle::asn1::crmf::CertTemplateBuilder
use bouncycastle::asn1::crmf::OptionalValidity
use bouncycastle::asn1::crmf::PKMACValue
use bouncycastle::asn1::crmf::POPOPrivKey
use bouncycastle::asn1::crmf::ProofOfPossession
use bouncycastle::asn1::crmf::SubsequentMessage
use bouncycastle::asn1::x500::X500Name
use bouncycastle::asn1::x509::ExtensionsGenerator
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::asn1::x509::Time
use bouncycastle::cert::CertIOException
use bouncycastle::operator::ContentSigner
use std::collection
use std::math

class CertificateRequestMessageBuilder {

    public func setRegInfo(regInfo: Array<AttributeTypeAndValue>): CertificateRequestMessageBuilder {
    this.regInfo = regInfo
    return this
    }

    public func setPublicKey(publicKey: SubjectPublicKeyInfo): CertificateRequestMessageBuilder {
    if (publicKey != null)        {
            templateBuilder.setPublicKey(publicKey) {
    }
    return this
    }

    public func setIssuer(issuer: X500Name): CertificateRequestMessageBuilder {
    if (issuer != null)        {
            templateBuilder.setIssuer(issuer) {
    }
    return this
    }

    public func setSubject(subject: X500Name): CertificateRequestMessageBuilder {
    if (subject != null)        {
            templateBuilder.setSubject(subject) {
    }
    return this
    }

    public func setSerialNumber(serialNumber: BigInt): CertificateRequestMessageBuilder {
    if (serialNumber != null)        {
            templateBuilder.setSerialNumber(new ASN1Integer(serialNumber)) {
    }
    return this
    }

    public func setValidity(notBeforeDate: Date, notAfterDate: Date): CertificateRequestMessageBuilder {
    templateBuilder.setValidity(new OptionalValidity(createTime(notBeforeDate), createTime(notAfterDate)))
    return this
    }

    public func createTime(date: Date): Time {
    if (date != null)        {
            return new Time(date) {
    }
    return null
    }

    public func addExtension(oid: ASN1ObjectIdentifier, critical: Bool, value: ASN1Encodable): CertificateRequestMessageBuilder {
    CRMFUtil.addExtension(extGenerator, oid, critical, value)
    return this
    }

    public func addControl(control: Control): CertificateRequestMessageBuilder {
    controls.append(control)
    return this
    }

    public func setProofOfPossessionSigningKeySigner(popSigner: ContentSigner): CertificateRequestMessageBuilder {
    if (popoPrivKey != null || popRaVerified != null || agreeMAC != null)        {
            throw new IllegalStateException("only one proof of possession allowed") {
    }
    this.popSigner = popSigner
    return this
    }

    public func setProofOfPossessionSubsequentMessage(msg: SubsequentMessage): CertificateRequestMessageBuilder {
    if (popSigner != null || popRaVerified != null || agreeMAC != null)        {
            throw new IllegalStateException("only one proof of possession allowed") {
    }
    this.popoType = ProofOfPossession.TYPE_KEY_ENCIPHERMENT
    this.popoPrivKey = new POPOPrivKey(msg)
    return this
    }

    public func setProofOfPossessionAgreeMAC(macValue: PKMACValue): CertificateRequestMessageBuilder {
    if (popSigner != null || popRaVerified != null || popoPrivKey != null)        {
            throw new IllegalStateException("only one proof of possession allowed") {
    }
    this.agreeMAC = macValue
    return this
    }

    public func setProofOfPossessionRaVerified(): CertificateRequestMessageBuilder {
    if (popSigner != null || popoPrivKey != null)        {
            throw new IllegalStateException("only one proof of possession allowed") {
    }
    this.popRaVerified = DERNull.INSTANCE
    return this
    }

    public func setAuthInfoPKMAC(pkmacBuilder: PKMACBuilder, password: Array<Rune>): CertificateRequestMessageBuilder {
    this.pkmacBuilder = pkmacBuilder
    this.password = password
    return this
    }

    public func setAuthInfoSender(sender: X500Name): CertificateRequestMessageBuilder {
    return setAuthInfoSender(new GeneralName(sender))
    }

    public func build(): CertificateRequestMessage {
    let v: ASN1EncodableVector = ASN1EncodableVector(3)
    v.append(new ASN1Integer(certReqId))
    if (!extGenerator.size == 0)        {
            templateBuilder.setExtensions(extGenerator.generate()) {
    }
    v.append(templateBuilder.build())
    if (!controls.size == 0)        {
            ASN1EncodableVector controlV = new ASN1EncodableVector();

            for (Iterator it = controls.iterator(); it.hasNext();)
            {
                Control control = (Control)it.next();

                controlV.append(new AttributeTypeAndValue(control.getType(), control.getValue()));
            }

            v.append(new DERSequence(controlV)) {
    }
    let request: CertRequest = CertRequest.getInstance(new DERSequence(v))
    var proofOfPossession: ProofOfPossession
    if (popSigner != null)        {
            CertTemplate template = request.getCertTemplate();

            ProofOfPossessionSigningKeyBuilder builder;
            if (template.getSubject() == null || template.getPublicKey() == null)
            {
                SubjectPublicKeyInfo pubKeyInfo = request.getCertTemplate().getPublicKey();
                builder = new ProofOfPossessionSigningKeyBuilder(pubKeyInfo);

                if (sender != null)
                {
                    builder.setSender(sender);
                }
                else
                {
                    builder.setPublicKeyMac(pkmacBuilder, password);
                }
            }
            else
            {
                builder = new ProofOfPossessionSigningKeyBuilder(request);
            }

            proofOfPossession = new ProofOfPossession(builder.build(popSigner)) {
    }
    else if (popoPrivKey != null)        {
            proofOfPossession = new ProofOfPossession(popoType, popoPrivKey);
        }
    else if (agreeMAC != null)        {
            proofOfPossession = new ProofOfPossession(ProofOfPossession.TYPE_KEY_AGREEMENT, new POPOPrivKey(agreeMAC));
        }
    else if (popRaVerified != null)        {
            proofOfPossession = new ProofOfPossession();
        }
    else        {
            proofOfPossession = new ProofOfPossession();
        }
    let certReqMsg: CertReqMsg = CertReqMsg(request, proofOfPossession, regInfo)
    return CertificateRequestMessage(certReqMsg)
    }

}