// SignatureSpiLe.cj — 自动翻译
// 源: org.bouncycastle.jcajce.provider.asymmetric.dstu.SignatureSpiLe
// 模块: bouncycastle::jcajce::provider::asymmetric::dstu

use bouncycastle::asn1::ASN1OctetString
use bouncycastle::asn1::DEROctetString
use std::io
use std::security

class SignatureSpiLe {

    public func engineSign(): Array<Int8> {
    let signature: Array<Int8> = ASN1OctetString.getInstance(super.engineSign()).getOctets()
    reverseBytes(signature)
    try        {
            return (new DEROctetString(signature)).getEncoded();
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

    public func engineVerify(sigBytes: Array<Int8>): Bool {
    var bytes: Array<Int8>? = null
    try        {
            bytes = ((ASN1OctetString)ASN1OctetString.fromByteArray(sigBytes)).getOctets();
        }
    catch (IOException e)        {
            throw new SignatureException("error decoding signature bytes.");
        }
    reverseBytes(bytes)
    try        {
            return super.engineVerify((new DEROctetString(bytes)).getEncoded());
        }
    catch (SignatureException e)        {
            throw e;
        }
    catch (Exception e)        {
            throw new SignatureException(e.toString());
        }
    }

}