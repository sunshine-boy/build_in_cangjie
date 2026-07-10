// GeneralPKIMessage.cj — 自动翻译
// 源: org.bouncycastle.cert.cmp.GeneralPKIMessage
// 模块: bouncycastle::cert::cmp

use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::cmp::PKIBody
use bouncycastle::asn1::cmp::PKIHeader
use bouncycastle::asn1::cmp::PKIMessage
use bouncycastle::cert::CertIOException
use std::io

class GeneralPKIMessage {

    static public func parseBytes(encoding: Array<Int8>): PKIMessage {
    try        {
            return PKIMessage.getInstance(ASN1Primitive.fromByteArray(encoding));
        }
    catch (ClassCastException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    catch (IllegalArgumentException e)        {
            throw new CertIOException("malformed data: " + e.getMessage(), e);
        }
    }

    public func getHeader(): PKIHeader {
    return pkiMessage.getHeader()
    }

    public func getBody(): PKIBody {
    return pkiMessage.getBody()
    }

    public func hasProtection(): Bool {
    return pkiMessage.getProtection() != null
    }

    public func toASN1Structure(): PKIMessage {
    return pkiMessage
    }

}