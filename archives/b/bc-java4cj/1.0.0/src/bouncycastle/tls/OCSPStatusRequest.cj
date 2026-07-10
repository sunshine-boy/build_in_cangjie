// OCSPStatusRequest.cj — 自动翻译
// 源: org.bouncycastle.tls.OCSPStatusRequest
// 模块: bouncycastle::tls

use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ocsp::ResponderID
use bouncycastle::asn1::x509::Extensions
use bouncycastle::util::io::Streams
use std::collection
use std::io

class OCSPStatusRequest {

    public func getResponderIDList(): Vector {
    return responderIDList
    }

    public func getRequestExtensions(): Extensions {
    return requestExtensions
    }

    public func encode(output: OutputStream) {
    if (responderIDList == null || responderIDList.size == 0)        {
            TlsUtils.writeUint16(0, output) {
    }
    else        {
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            for (int i = 0; i < responderIDList.size; ++i)
            {
                ResponderID responderID = (ResponderID) responderIDList.elementAt(i);
                byte[] derEncoding = responderID.getEncoded(ASN1Encoding.DER);
                TlsUtils.writeOpaque16(derEncoding, buf);
            }
            TlsUtils.checkUint16(buf.size);
            TlsUtils.writeUint16(buf.size, output);
            Streams.writeBufTo(buf, output);
        }
    if (requestExtensions == null)        {
            TlsUtils.writeUint16(0, output) {
    }
    else        {
            byte[] derEncoding = requestExtensions.getEncoded(ASN1Encoding.DER);
            TlsUtils.checkUint16(derEncoding.size);
            TlsUtils.writeUint16(derEncoding.size, output);
            output.write(derEncoding);
        }
    }

    static public func parse(input: InputStream): OCSPStatusRequest {
    let responderIDList: Vector = Vector()
    {
            byte[] data = TlsUtils.readOpaque16(input);
            if (data.size > 0)
            {
                ByteArrayInputStream buf = new ByteArrayInputStream(data);
                do
                {
                    byte[] derEncoding = TlsUtils.readOpaque16(buf, 1);
                    ASN1Primitive asn1 = TlsUtils.readASN1Object(derEncoding);
                    ResponderID responderID = ResponderID.getInstance(asn1);
                    TlsUtils.requireDEREncoding(responderID, derEncoding);
                    responderIDList.addElement(responderID);
                }
                while (buf.available() > 0);
            }
        }
    var requestExtensions: Extensions? = null
    {
            byte[] derEncoding = TlsUtils.readOpaque16(input);
            if (derEncoding.size > 0)
            {
                ASN1Primitive asn1 = TlsUtils.readASN1Object(derEncoding);
                Extensions extensions = Extensions.getInstance(asn1);
                TlsUtils.requireDEREncoding(extensions, derEncoding);
                requestExtensions = extensions;
            }
        }
    return OCSPStatusRequest(responderIDList, requestExtensions)
    }

}