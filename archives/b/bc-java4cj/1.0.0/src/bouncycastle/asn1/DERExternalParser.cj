// DERExternalParser.cj — 自动翻译
// 源: org.bouncycastle.asn1.DERExternalParser
// 模块: bouncycastle::asn1

use std::io

class DERExternalParser {

    public func readObject(): ASN1Encodable {
    return _parser.readObject()
    }

    public func getLoadedObject(): ASN1Primitive {
    return parse(_parser)
    }

    public func toASN1Primitive(): ASN1Primitive {
    try        {
            return getLoadedObject();
        }
    catch (IOException ioe)        {
            throw new ASN1ParsingException("unable to get DER object", ioe);
        }
    catch (IllegalArgumentException ioe)        {
            throw new ASN1ParsingException("unable to get DER object", ioe);
        }
    }

}