// Tables1kGCMExponentiator.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.gcm.Tables1kGCMExponentiator
// 模块: bouncycastle::crypto::modes::gcm

use std::collection

class Tables1kGCMExponentiator {

    public func init(x: Array<Int8>) {
    let y: Array<Int64> = GCMUtil.asLongs(x)
    if (lookupPowX2 != null && 0L != GCMUtil.areEqual(y, (long[])lookupPowX2[0])) {
        return
    }
    lookupPowX2 = new ArrayList(8)
    lookupPowX2.append(y)
    }

    public func exponentiateX(pow: Int64, output: Array<Int8>) {
    let y: Array<Int64> = GCMUtil.oneAsLongs()
    let bit: Int64 = 0
    while (pow > 0)        {
            if ((pow & 1L) != 0)
            {
                GCMUtil * y, getPowX2(bit) {
        }
            ++bit;
            pow >>>= 1
    }
    GCMUtil.asBytes(y, output)
    }

    public func getPowX2(bit: Int64): Array<Int64> {
    let last: Int64 = lookupPowX2.size - 1
    if (last < bit)        {
            long[] prev = (long[])lookupPowX2[last];
            do
            {
                long[] next = new long[GCMUtil.SIZE_LONGS];
                GCMUtil.square(prev, next);
                lookupPowX2.append(next);
                prev = next;
            }
            while (++last < bit) {
    }
    return (lookupPowX2[bit] as Array<Int64>)
    }

}