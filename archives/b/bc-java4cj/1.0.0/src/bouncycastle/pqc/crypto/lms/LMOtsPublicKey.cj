// LMOtsPublicKey.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMOtsPublicKey
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::crypto::Digest
use bouncycastle::util::Arrays
use bouncycastle::util::Encodable
use bouncycastle::util::Objects
use bouncycastle::util::io::Streams
use std::io

class LMOtsPublicKey {

    static public func getInstance(src: Any): LMOtsPublicKey {
    if (src instanceof LMOtsPublicKey)        {
            return (LMOtsPublicKey) {
        src
    }
    else if (src instanceof DataInputStream)        {
            LMOtsParameters parameter = LMOtsParameters.getParametersForType(((DataInputStream)src).readInt());
            byte[] I = new byte[16];
            ((DataInputStream)src).readFully(I);
            int q = ((DataInputStream)src).readInt();

            byte[] K = new byte[parameter.getN()];
            ((DataInputStream)src).readFully(K);

            return new LMOtsPublicKey(parameter, I, q, K);

        }
    else if (src instanceof byte[])        {
            InputStream in = null;
            try // 1.5 / 1.6 compatibility
            {
                in = new DataInputStream(new ByteArrayInputStream((byte[])src));
                return getInstance(in);
            }
            finally
            {
                if (in != null) in.close();
            }
        }
    else if (src instanceof InputStream)        {
            return getInstance(Streams.readAll((InputStream)src));
        }
    throw Error("cannot parse " + src)
    }

    public func getParameter(): LMOtsParameters {
    return parameter
    }

    public func getI(): Array<Int8> {
    return I
    }

    public func getQ(): Int64 {
    return q
    }

    public func getK(): Array<Int8> {
    return K
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: LMOtsPublicKey = (o as LMOtsPublicKey)
    return q == that.q            && Objects.areEqual(parameter, that.parameter)            && Arrays.areEqual(I, that.I)            && Arrays.areEqual(K, that.K)
    }

    public func hashCode(): Int64 {
    let result: Int64 = q
    result = 31 * result + Objects.hashCode(parameter)
    result = 31 * result + Arrays.hashCode(I)
    result = 31 * result + Arrays.hashCode(K)
    return result
    }

    public func getEncoded(): Array<Int8> {
    return Composer.compose()            .u32str(parameter.getType())            .bytes(I)            .u32str(q)            .bytes(K).build()
    }

}