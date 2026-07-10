// PKIArchiveControl.cj — 自动翻译
// 源: org.bouncycastle.cert.crmf.PKIArchiveControl
// 模块: bouncycastle::cert::crmf

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::ContentInfo
use bouncycastle::asn1::cms::EnvelopedData
use bouncycastle::asn1::crmf::CRMFObjectIdentifiers
use bouncycastle::asn1::crmf::EncryptedKey
use bouncycastle::asn1::crmf::PKIArchiveOptions
use bouncycastle::cms::CMSEnvelopedData
use bouncycastle::cms::CMSException

class PKIArchiveControl {

    public func getType(): ASN1ObjectIdentifier {
    return type
    }

    public func getValue(): ASN1Encodable {
    return pkiArchiveOptions
    }

    public func getArchiveType(): Int64 {
    return pkiArchiveOptions.getType()
    }

    public func isEnvelopedData(): Bool {
    let encKey: EncryptedKey = EncryptedKey.getInstance(pkiArchiveOptions.getValue())
    return !encKey.isEncryptedValue()
    }

    public func getEnvelopedData(): CMSEnvelopedData {
    try        {
            EncryptedKey encKey = EncryptedKey.getInstance(pkiArchiveOptions.getValue());
            EnvelopedData data = EnvelopedData.getInstance(encKey.getValue());

            return new CMSEnvelopedData(new ContentInfo(CMSObjectIdentifiers.envelopedData, data));
        }
    catch (CMSException e)        {
            throw new CRMFException("CMS parsing error: " + e.getMessage(), e.getCause());
        }
    catch (Exception e)        {
            throw new CRMFException("CRMF parsing error: " + e.getMessage(), e);
        }
    }

}