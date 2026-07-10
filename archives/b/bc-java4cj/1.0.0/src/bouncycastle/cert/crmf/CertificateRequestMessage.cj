// CertificateRequestMessage.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.CertificateRequestMessage
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Object
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1UTF8String
use bouncycastle::asn1::crmf::AttributeTypeAndValue
use bouncycastle::asn1::crmf::CRMFObjectIdentifiers
use bouncycastle::asn1::crmf::CertReqMsg
use bouncycastle::asn1::crmf::CertTemplate
use bouncycastle::asn1::crmf::Controls
use bouncycastle::asn1::crmf::PKIArchiveOptions
use bouncycastle::asn1::crmf::PKMACValue
use bouncycastle::asn1::crmf::POPOSigningKey
use bouncycastle::asn1::crmf::ProofOfPossession
use bouncycastle::cert::CertIOException
use bouncycastle::operator::ContentVerifier
use bouncycastle::operator::ContentVerifierProvider
use bouncycastle::operator::OperatorCreationException
use bouncycastle::util::Encodable
use std::io

class CertificateRequestMessage {

    static public func parseBytes(encoding: Array<Int8>): CertReqMsg {
    try        {
            return CertReqMsg.getInstance(encoding);
        }
    catch (ClassCastException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    }

    public func toASN1Structure(): CertReqMsg {
    return certReqMsg
    }

    public func getCertReqId(): ASN1Integer {
    return certReqMsg.getCertReq().getCertReqId()
    }

    public func getCertTemplate(): CertTemplate {
    return this.certReqMsg.getCertReq().getCertTemplate()
    }

    public func hasControls(): Bool {
    return controls != null
    }

    public func hasControl(type: ASN1ObjectIdentifier): Bool {
    return findControl(type) != null
    }

    public func getControl(type: ASN1ObjectIdentifier): Control {
    let found: AttributeTypeAndValue = findControl(type)
    if (found != null)        {
            if (found.getType().equals(CRMFObjectIdentifiers.id_regCtrl_pkiArchiveOptions))
            {
                return new PKIArchiveControl(PKIArchiveOptions.getInstance(found.getValue()));
            }
            if (found.getType().equals(CRMFObjectIdentifiers.id_regCtrl_regToken))
            {
                return new RegTokenControl(ASN1UTF8String.getInstance(found.getValue()));
            }
            if (found.getType().equals(CRMFObjectIdentifiers.id_regCtrl_authenticator))
            {
                return new AuthenticatorControl(ASN1UTF8String.getInstance(found.getValue())) {
        ;
            }
    }
    return null
    }

    public func findControl(type: ASN1ObjectIdentifier): AttributeTypeAndValue {
    if (controls == null) {
        return null
    }
    let tAndVs: Array<AttributeTypeAndValue> = controls.toAttributeTypeAndValueArray()
    var found: AttributeTypeAndValue? = null
    var i = 0
    while (i != tAndVs.size) {
        if (tAndVs[i].getType().equals(type)) {
            found = tAndVs[i];
                break
        }
        i++
    }
    return found
    }

    public func hasProofOfPossession(): Bool {
    return this.certReqMsg.getPop() != null
    }

    public func getProofOfPossessionType(): Int64 {
    return this.certReqMsg.getPop().getType()
    }

    public func hasSigningKeyProofOfPossessionWithPKMAC(): Bool {
    let pop: ProofOfPossession = certReqMsg.getPop()
    if (pop.getType() != popSigningKey) {
        return false
    }
    let popoSign: POPOSigningKey = POPOSigningKey.getInstance(pop.getObject())
    return popoSign.getPoposkInput().getPublicKeyMAC() != null
    }

    public func isValidSigningKeyPOP(verifierProvider: ContentVerifierProvider): Bool {
    let pop: ProofOfPossession = certReqMsg.getPop()
    if (pop.getType() != popSigningKey)        {
            throw new IllegalStateException("not Signing Key type of proof of possession") {
    }
    let popoSign: POPOSigningKey = POPOSigningKey.getInstance(pop.getObject())
    if (popoSign.getPoposkInput() != null && popoSign.getPoposkInput().getPublicKeyMAC() != null)        {
            throw new IllegalStateException("verification requires password check") {
    }
    return verifySignature(verifierProvider, popoSign)
    }

    public func verifySignature(verifierProvider: ContentVerifierProvider, popoSign: POPOSigningKey): Bool {
    var verifier: ContentVerifier
    try        {
            verifier = verifierProvider[popoSign.getAlgorithmIdentifier(]);
        }
    catch (OperatorCreationException e)        {
            throw new CRMFException("unable to create verifier: " + e.getMessage(), e);
        }
    let obj: ASN1Object = popoSign.getPoposkInput()
    if (obj == null)        {
            obj = certReqMsg.getCertReq() {
    }
    CRMFUtil.derEncodeToStream(obj, verifier.getOutputStream())
    return verifier.verify(popoSign.getSignature().getOctets())
    }

    public func getEncoded(): Array<Int8> {
    return certReqMsg.getEncoded()
    }

}