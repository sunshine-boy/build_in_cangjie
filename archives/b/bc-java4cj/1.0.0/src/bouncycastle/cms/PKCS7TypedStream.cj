// PKCS7TypedStream.cj — 自动翻译
// 源: org.bouncycastle.cms.PKCS7TypedStream
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use std::io

class PKCS7TypedStream {

    public func getContent(): ASN1Encodable {
    return content
    }

    public func getContentStream(): InputStream {
    try        {
            return getContentStream(content);
        }
    catch (IOException e)        {
            throw new CMSRuntimeException("unable to convert content to stream: " + e.getMessage(), e);
        }
    }

    public func drain() {
    content.toASN1Primitive()
    // this will parse in the data
    }

}