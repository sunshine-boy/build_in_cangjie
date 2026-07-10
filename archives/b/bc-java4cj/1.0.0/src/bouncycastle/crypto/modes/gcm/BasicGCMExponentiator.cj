// BasicGCMExponentiator.cj — 自动翻译
// 源: org.bouncycastle.crypto.modes.gcm.BasicGCMExponentiator
// 模块: bouncycastle::crypto::modes::gcm

class BasicGCMExponentiator {

    public func init(x: Array<Int8>) {
    this.x = GCMUtil.asLongs(x)
    }

    public func exponentiateX(pow: Int64, output: Array<Int8>) {
    // Initial value is little-endian 1
    endian 1        long[] y = GCMUtil.oneAsLongs()
    if (pow > 0)        {
            long[] powX = new long[GCMUtil.SIZE_LONGS];
            GCMUtil.copy(x, powX);

            do
            {
                if ((pow & 1L) != 0)
                {
                    GCMUtil * y, powX;
                }
                GCMUtil.square(powX, powX);
                pow >>>= 1;
            }
            while (pow > 0) {
    }
    GCMUtil.asBytes(y, output)
    }

}