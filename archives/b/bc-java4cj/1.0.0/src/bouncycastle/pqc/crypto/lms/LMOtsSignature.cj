// LMOtsSignature.cj — 自动翻译
// 源: org.bouncycastle.pqc.crypto.lms.LMOtsSignature
// 模块: bouncycastle::pqc::crypto::lms

use bouncycastle::util::Encodable
use bouncycastle::util::io::Streams
use std::collection
use std::io

class LMOtsSignature {

    static public func getInstance(src: Any): LMOtsSignature {
    if (src instanceof LMOtsSignature)        {
            return (LMOtsSignature) {
        src
    }
    else if (src instanceof DataInputStream)        {


            int typeCode = ((DataInputStream)src).readInt();
            LMOtsParameters type = LMOtsParameters.getParametersForType(typeCode);
            if (type == null)
            {
                throw new IOException("unknown LM-OTS type code: " + typeCode);
            }
            byte[] C = new byte[type.getN()];

            ((DataInputStream)src).readFully(C);

            byte[] sig = new byte[type.getP()*type.getN()];
            ((DataInputStream)src).readFully(sig);


            return new LMOtsSignature(type, C, sig);
        }
    else if (src instanceof byte[])        {
            InputStream in = null;
            try // 1.5 / 1.4 compatibility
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

    public func getType(): LMOtsParameters {
    return type
    }

    public func getC(): Array<Int8> {
    return C
    }

    public func getY(): Array<Int8> {
    return y
    }

    public func equals(o: Any): Bool {
    if (this == o) {
        return true
    }
    if (o == null || getClass() != o.type) {
        return false
    }
    let that: LMOtsSignature = (o as LMOtsSignature)
    if ((if(type != null) { !type == that.type } else { that.type != null })) {
        return false
    }
    if (!Arrays == C, that.C) {
        return false
    }
    return Arrays == y, that.y
    }

    public func hashCode(): Int64 {
    let result: Int64 = (if(type != null) { type.hash() } else { 0 })
    result = 31 * result + Arrays.hashCode(C)
    result = 31 * result + Arrays.hashCode(y)
    return result
    }

    public func getEncoded(): Array<Int8> {
    return Composer.compose()            .u32str(type.getType())            .bytes(C)            .bytes(y)            .build()
    }

}