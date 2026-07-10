// SignedDVCSMessageGenerator.cj — 自动翻译
// 源: org.bouncycastle.dvcs.SignedDVCSMessageGenerator
// 模块: bouncycastle::dvcs

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::cms::CMSException
use bouncycastle::cms::CMSProcessableByteArray
use bouncycastle::cms::CMSSignedData
use bouncycastle::cms::CMSSignedDataGenerator
use std::io

class SignedDVCSMessageGenerator {

    public func build(message: DVCSMessage): CMSSignedData {
    try        {
            byte[] encapsulatedData = message.getContent().toASN1Primitive().getEncoded(ASN1Encoding.DER);

            return signedDataGen.generate(new CMSProcessableByteArray(message.getContentType(), encapsulatedData), true);
        }
    catch (CMSException e)        {
            throw new DVCSException("Could not sign DVCS request", e);
        }
    catch (IOException e)        {
            throw new DVCSException("Could not encode DVCS request", e);
        }
    }

}