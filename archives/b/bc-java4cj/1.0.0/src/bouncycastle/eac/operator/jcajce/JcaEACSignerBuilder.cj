// JcaEACSignerBuilder.cj — 自动翻译
// 源: org.bouncycastle.eac.operator.jcajce.JcaEACSignerBuilder
// 模块: bouncycastle::eac::operator::jcajce

use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1ObjectIdentifier
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::eac::EACObjectIdentifiers
use bouncycastle::eac::operator::EACSigner
use bouncycastle::operator::OperatorCreationException
use bouncycastle::operator::OperatorStreamException
use bouncycastle::operator::RuntimeOperatorException
use std::collection
use std::io
use std::math
use std::security

class JcaEACSignerBuilder {

    public func setProvider(providerName: String): JcaEACSignerBuilder {
    this.helper = new NamedEACHelper(providerName)
    return this
    }

    public func build(algorithm: String, privKey: PrivateKey): EACSigner {
    return build((ASN1ObjectIdentifier)sigNames[algorithm], privKey)
    }

    public func getUsageIdentifier(): ASN1ObjectIdentifier {
    return usageOid
    }

    public func getOutputStream(): OutputStream {
    return sigStream
    }

    public func getSignature(): Array<Int8> {
    try                {
                    byte[] signature = sigStream.getSignature();

                    if (usageOid.on(EACObjectIdentifiers.id_TA_ECDSA))
                    {
                        return reencode(signature);
                    }

                    return signature;
                }
    catch (SignatureException e)                {
                    throw new RuntimeOperatorException("exception obtaining signature: " + e.getMessage(), e);
                }
    }

    static public func max(el1: Int64, el2: Int64): Int64 {
    return (if(el1 > el2) { el1 } else { el2 })
    }

    static public func reencode(rawSign: Array<Int8>): Array<Int8> {
    let sData: ASN1Sequence = ASN1Sequence.getInstance(rawSign)
    let r: BigInt = ASN1Integer.getInstance(sData.getObjectAt(0)).getValue()
    let s: BigInt = ASN1Integer.getInstance(sData.getObjectAt(1)).getValue()
    let rB: Array<Int8> = r.toByteArray()
    let sB: Array<Int8> = s.toByteArray()
    let rLen: Int64 = unsignedIntLength(rB)
    let sLen: Int64 = unsignedIntLength(sB)
    var ret: Array<Int8>
    let len: Int64 = max(rLen, sLen)
    // TODO: ideally this would be based on the field length
    // if both sides are short, len might be short
    d lengthbe short        if ((len & 0x01) != 0)        {
            len++;
        }
    ret = new byte[len * 2]
    ret.fill((byte)0)
    copyUnsignedInt(rB, ret, len - rLen)
    copyUnsignedInt(sB, ret, 2 * len - sLen)
    return ret
    }

    static public func unsignedIntLength(i: Array<Int8>): Int64 {
    let len: Int64 = i.size
    if (i[0] == 0) {
        len--
    }
    return len
    }

    static public func copyUnsignedInt(src: Array<Int8>, dst: Array<Int8>, offset: Int64) {
    let len: Int64 = src.size
    let readoffset: Int64 = 0
    if (src[0] == 0) {
        len--;
            readoffset = 1
    }
    Array::copyOf(src,  len)
    }

    public func write(bytes: Array<Int8>, off: Int64, len: Int64) {
    try            {
                sig.update(bytes, off, len);
            }
    catch (SignatureException e)            {
                throw new OperatorStreamException("exception in content signer: " + e.getMessage(), e);
            }
    }

}