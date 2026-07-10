// VSDRequestData.cj — 自动翻译
// 源: org.bouncycastle.dvcs.VSDRequestData
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::dvcs::Data
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSSignedData

interface VSDRequestData {

    public func initDocument() {
    if (doc == null)        {
            if (data.getMessage() == null)
            {
                throw new DVCSConstructionException("DVCSRequest.data.message should be specified for VSD service");
            }
            try
            {
                doc = new CMSSignedData(data.getMessage().getOctets());
            }
            catch (CMSException e)
            {
                throw new DVCSConstructionException("Can't read CMS SignedData from input", e) {
        ;
            }
    }
    }

    public func getMessage(): Array<Int8> {
    return data.getMessage().getOctets()
    }

    public func getParsedMessage(): CMSSignedData {
    return doc
    }

}