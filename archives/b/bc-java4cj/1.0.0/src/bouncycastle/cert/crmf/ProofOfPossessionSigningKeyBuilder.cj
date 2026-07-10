// ProofOfPossessionSigningKeyBuilder.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.ProofOfPossessionSigningKeyBuilder
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::DERBitString
use bouncycastle::asn1::crmf::CertRequest
use bouncycastle::asn1::crmf::PKMACValue
use bouncycastle::asn1::crmf::POPOSigningKey
use bouncycastle::asn1::crmf::POPOSigningKeyInput
use bouncycastle::asn1::x509::GeneralName
use bouncycastle::asn1::x509::SubjectPublicKeyInfo
use bouncycastle::operator::ContentSigner

class ProofOfPossessionSigningKeyBuilder {

    public func setSender(name: GeneralName): ProofOfPossessionSigningKeyBuilder {
    this.name = name
    return this
    }

    public func setPublicKeyMac(builder: PKMACBuilder, password: Array<Rune>): ProofOfPossessionSigningKeyBuilder {
    this.publicKeyMAC = PKMACValueGenerator.generate(builder, password, pubKeyInfo)
    return this
    }

    public func build(signer: ContentSigner): POPOSigningKey {
    if (name != null && publicKeyMAC != null)        {
            throw new IllegalStateException("name and publicKeyMAC cannot both be set.") {
    }
    var popo: POPOSigningKeyInput
    if (certRequest != null)        {
            popo = null;

            CRMFUtil.derEncodeToStream(certRequest, signer.getOutputStream()) {
    }
    else if (name != null)        {
            popo = new POPOSigningKeyInput(name, pubKeyInfo);

            CRMFUtil.derEncodeToStream(popo, signer.getOutputStream());
        }
    else        {
            popo = new POPOSigningKeyInput(publicKeyMAC, pubKeyInfo);

            CRMFUtil.derEncodeToStream(popo, signer.getOutputStream());
        }
    return new POPOSigningKey(popo, signer.getAlgorithmIdentifier(), new DERBitString(signer.getSignature()))
    }

}