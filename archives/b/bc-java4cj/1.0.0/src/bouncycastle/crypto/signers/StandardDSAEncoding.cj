// StandardDSAEncoding.cj — 自动翻译
// 源: org.bouncycastle.crypto.signers.StandardDSAEncoding
// 模块: bouncycastle::crypto::signers

use bouncycastle::asn1::ASN1EncodableVector
use bouncycastle::asn1::ASN1Encoding
use bouncycastle::asn1::ASN1Integer
use bouncycastle::asn1::ASN1Primitive
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std::io
use std::math

class StandardDSAEncoding {

    public func decode(n: BigInt, encoding: Array<Int8>): Array<BigInt> {
    let seq: ASN1Sequence = ASN1Sequence.getInstance(encoding)
    if (seq.size == 2)        {
            BigInteger r = decodeValue(n, seq, 0);
            BigInteger s = decodeValue(n, seq, 1);

            byte[] expectedEncoding = encode(n, r, s);
            if (Arrays.areEqual(expectedEncoding,  encoding)) {
        return new BigInteger[]{ r, s };
            }
    }
    throw Error("Malformed signature")
    }

    public func encode(n: BigInt, r: BigInt, s: BigInt): Array<Int8> {
    return new DERSequence(            encodeValue(n, r),            encodeValue(n, s)        ).getEncoded(ASN1Encoding.DER)
    }

    public func checkValue(n: BigInt, x: BigInt): BigInt {
    if (x.sign() < 0 || (null != n && x.compareTo(n) >= 0))        {
            throw new IllegalArgumentException("Value out of range") {
    }
    return x
    }

    public func decodeValue(n: BigInt, s: ASN1Sequence, pos: Int64): BigInt {
    return checkValue(n, ((ASN1Integer)s.getObjectAt(pos)).getValue())
    }

    public func encodeValue(n: BigInt, x: BigInt): ASN1Integer {
    return new ASN1Integer(checkValue(n, x))
    }

}