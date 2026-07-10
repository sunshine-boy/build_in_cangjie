// PKCS7ProcessableObject.cj — 自动翻译
// 源: org.bouncycastle.cms.PKCS7ProcessableObject
// 模块: bouncycastle::cms

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use std::collection
use std::io

class PKCS7ProcessableObject {

    public func getContentType(): ASN1ObjectIdentifier {
    return type
    }

    public func write(cOut: OutputStream) {
    if (structure instanceof ASN1Sequence)        {
            ASN1Sequence s = ASN1Sequence.getInstance(structure);

            for (Iterator it = s.iterator(); it.hasNext();)
            {
                ASN1Encodable enc = (ASN1Encodable)it.next();

                cOut.write(enc.toASN1Primitive().getEncoded(ASN1Encoding.DER)) {
        ;
            }
    }
    else        {
            byte[] encoded = structure.toASN1Primitive().getEncoded(ASN1Encoding.DER);
            int index = 1;

            while ((encoded[index] & 0xff) > 127)
            {
                index++;
            }

            index++;

            cOut.write(encoded, index, encoded.size - index);
        }
    }

    public func getContent(): Any {
    return structure
    }

}