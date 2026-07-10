// ItsUtils.cj — 自动翻译
// 源: org.bouncycastle.oer.its.ItsUtils
// 模块: bouncycastle::oer::its

use bouncycastle::asn1::ASN1Encodable
use bouncycastle::asn1::ASN1Sequence
use bouncycastle::asn1::DERSequence
use bouncycastle::util::Arrays
use std
use std::collection
use std::security

class ItsUtils {

    static public func octetStringFixed(octets: Array<Int8>, n: Int64): Array<Int8> {
    if (octets.size != n)        {
            throw new IllegalArgumentException("octet string out of range") {
    }
    return octets
    }

    static public func toSequence(objs: Array): ASN1Sequence {
    return new DERSequence((ASN1Encodable[])objs.toArray(new ASN1Encodable[0]))
    }

    public func run(): T {
    try                {
                    List<T> accumulator = ArrayList();
                    for (Iterator<ASN1Encodable> it = sequence.iterator(); it.hasNext(); )
                    {
                        Method m = type.getMethod("getInstance", Object.class);
                        accumulator.append(type.cast(m.invoke(null, it.next())));
                    }
                    return accumulator;
                }
    catch (Exception ex)                {
                    throw new IllegalStateException("could not invoke getInstance on type " + ex.getMessage(), ex);
                }
    }

}