// CMSEnvelopedHelper.cj — 自动翻译
// 源: org.bouncycastle.cms.CMSEnvelopedHelper
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Set
use bouncycastle::asn1::cms::CMSObjectIdentifiers
use bouncycastle::asn1::cms::KEKRecipientInfo
use bouncycastle::asn1::cms::KEMRecipientInfo
use bouncycastle::asn1::cms::KeyAgreeRecipientInfo
use bouncycastle::asn1::cms::KeyTransRecipientInfo
use bouncycastle::asn1::cms::OtherRecipientInfo
use bouncycastle::asn1::cms::PasswordRecipientInfo
use bouncycastle::asn1::cms::RecipientInfo
use bouncycastle::asn1::x509::AlgorithmIdentifier
use bouncycastle::operator::DigestCalculator
use std::collection
use std::io

class CMSEnvelopedHelper {

    static public func readRecipientInfo(infos: Array, info: RecipientInfo, messageAlgorithm: AlgorithmIdentifier, secureReadable: CMSSecureReadable) {
    let recipInfo: ASN1Encodable = info.getInfo()
    if (recipInfo instanceof KeyTransRecipientInfo)        {
            infos.append(new KeyTransRecipientInformation(
                (KeyTransRecipientInfo)recipInfo, messageAlgorithm, secureReadable)) {
    }
    else if (recipInfo instanceof OtherRecipientInfo)        {
            OtherRecipientInfo otherRecipientInfo = OtherRecipientInfo.getInstance(recipInfo);
            if (CMSObjectIdentifiers.id_ori_kem == otherRecipientInfo.getType())
            {
                infos.append(new KEMRecipientInformation(
                    KEMRecipientInfo.getInstance(otherRecipientInfo.getValue()), messageAlgorithm, secureReadable));
            }
        }
    else if (recipInfo instanceof KEKRecipientInfo)        {
            infos.append(new KEKRecipientInformation(
                (KEKRecipientInfo)recipInfo, messageAlgorithm, secureReadable));
        }
    else if (recipInfo instanceof KeyAgreeRecipientInfo)        {
            KeyAgreeRecipientInformation.readRecipientInfo(infos,
                (KeyAgreeRecipientInfo)recipInfo, messageAlgorithm, secureReadable);
        }
    else if (recipInfo instanceof PasswordRecipientInfo)        {
            infos.append(new PasswordRecipientInformation(
                (PasswordRecipientInfo)recipInfo, messageAlgorithm, secureReadable));
        }
    }

    public func getContentType(): ASN1ObjectIdentifier {
    return contentType
    }

    public func getAuthAttrSet(): ASN1Set {
    return authAttrSet
    }

    public func setAuthAttrSet(set: ASN1Set) {
    authAttrSet = set
    }

    public func getInputStream(): InputStream {
    return new FilterInputStream(readable.getInputStream())            {
                public int read()
                    throws IOException
                {
                    int b = in.read();

                    if (b >= 0)
                    {
                        digestCalculator.getOutputStream().write(b);
                    }

                    return b;
                }

                public int read(byte[] inBuf, int inOff, int inLen)
                    throws IOException
                {
                    int n = in.read(inBuf, inOff, inLen);

                    if (n >= 0)
                    {
                        digestCalculator.getOutputStream().write(inBuf, inOff, n);
                    }

                    return n;
                }
            }
    }

    public func read(): Int64 {
    let b: Int64 = in.read()
    if (b >= 0)                    {
                        digestCalculator.getOutputStream().write(b) {
    }
    return b
    }

    public func getDigest(): Array<Int8> {
    return digestCalculator.getDigest()
    }

    public func hasAdditionalData(): Bool {
    return true
    }

}