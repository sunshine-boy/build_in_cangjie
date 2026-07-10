// EACCertificateBuilder.cj — 自动翻译
// 源: org.bouncycastle.eac.EACCertificateBuilder
// 模块: bouncycastle::eac

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1TaggedObject
use bouncycastle::asn1::BERTags
use bouncycastle::asn1::DEROctetString
use bouncycastle::asn1::DERTaggedObject
use bouncycastle::asn1::eac::CVCertificate
use bouncycastle::asn1::eac::CertificateBody
use bouncycastle::asn1::eac::CertificateHolderAuthorization
use bouncycastle::asn1::eac::CertificateHolderReference
use bouncycastle::asn1::eac::CertificationAuthorityReference
use bouncycastle::asn1::eac::EACTags
use bouncycastle::asn1::eac::PackedDate
use bouncycastle::asn1::eac::PublicKeyDataObject
use bouncycastle::eac::operator::EACSigner
use std::io

class EACCertificateBuilder {

    public func buildBody(): CertificateBody {
    var certificateProfileIdentifier: ASN1TaggedObject
    certificateProfileIdentifier = new DERTaggedObject(false, BERTags.APPLICATION,                EACTags.INTERCHANGE_PROFILE, new DEROctetString(ZeroArray))
    let body: CertificateBody = CertificateBody(certificateProfileIdentifier,                certificationAuthorityReference,                publicKey,                certificateHolderReference,                certificateHolderAuthorization,                certificateEffectiveDate,                certificateExpirationDate)
    return body
    }

    public func build(signer: EACSigner): EACCertificateHolder {
    try        {
            CertificateBody body = buildBody();

            OutputStream vOut = signer.getOutputStream();

            vOut.write(body.getEncoded(ASN1Encoding.DER));

            vOut.close();

            return new EACCertificateHolder(new CVCertificate(body, signer.getSignature()));
        }
    catch (Exception e)        {
            throw new EACException("unable to process signature: " + e.getMessage(), e);
        }
    }

}